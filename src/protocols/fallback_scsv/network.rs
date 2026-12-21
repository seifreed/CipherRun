use super::FallbackScsvTester;
use super::model::ScsvSupport;
use crate::Result;
use crate::constants::{CONTENT_TYPE_ALERT, TLS_RECORD_HEADER_SIZE};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

impl FallbackScsvTester<'_> {
    pub(super) async fn test_scsv_all_ips(&self, test_version: u16) -> Result<ScsvSupport> {
        let addrs = self.target.socket_addrs();

        if addrs.is_empty() {
            #[rustfmt::skip]
            tracing::debug!(event_name = "tls_fallback_scsv.completed", outcome = "inconclusive", reason = "no_socket_addresses", "SCSV test has no resolved socket addresses");
            return Ok(ScsvSupport::inconclusive());
        }

        #[rustfmt::skip]
        tracing::info!(event_name = "tls_fallback_scsv.started", ip_count = addrs.len(), "Testing TLS_FALLBACK_SCSV");

        let mut all_support = true;
        let mut inconclusive = false;

        for (idx, addr) in addrs.iter().enumerate() {
            let ip_supports = self.test_scsv_on_ip(test_version, *addr).await?;
            let outcome = scsv_ip_outcome(ip_supports);

            #[rustfmt::skip]
            tracing::debug!(event_name = "tls_fallback_scsv.ip.completed", index = idx + 1, total = addrs.len(), supported = ip_supports.supported, inconclusive = ip_supports.inconclusive, outcome, "TLS_FALLBACK_SCSV test completed for address");

            if ip_supports.inconclusive {
                inconclusive = true;
            }

            if !ip_supports.supported {
                all_support = false;
            }
        }

        Ok(aggregate_scsv_support(all_support, inconclusive))
    }

    pub(super) async fn test_scsv_on_ip(
        &self,
        test_version: u16,
        addr: std::net::SocketAddr,
    ) -> Result<ScsvSupport> {
        match self.starttls_connect(addr, Duration::from_secs(5)).await {
            Ok(mut stream) => {
                let client_hello_no_scsv =
                    self.build_client_hello_with_scsv(test_version, false)?;

                #[rustfmt::skip]
                tracing::debug!(event_name = "tls_fallback_scsv.baseline.started", protocol_version = format!("0x{test_version:04x}"), "Sending baseline ClientHello");

                stream.write_all(&client_hello_no_scsv).await?;

                let baseline =
                    timeout(Duration::from_secs(3), Self::read_tls_record(&mut stream)).await;
                if !self.baseline_fallback_accepted_record(baseline) {
                    #[rustfmt::skip]
                    tracing::debug!(event_name = "tls_fallback_scsv.baseline.completed", protocol_version = test_version, outcome = "inconclusive", reason = "baseline_not_accepted", "Baseline fallback without SCSV did not complete cleanly");
                    return Ok(ScsvSupport::inconclusive());
                }

                // Close the baseline connection first: a server that handles
                // one connection at a time would otherwise never answer the
                // SCSV probe and the result would turn inconclusive.
                drop(stream);
                let stream = self.starttls_connect(addr, Duration::from_secs(5)).await;
                let Ok(mut stream) = stream else {
                    #[rustfmt::skip]
                    tracing::debug!(event_name = "tls_fallback_scsv.reconnect.failed", error_type = "transport", protocol_version = test_version, outcome = "inconclusive", "Failed to reconnect for SCSV probe");
                    return Ok(ScsvSupport::inconclusive());
                };

                let client_hello_scsv = self.build_client_hello_with_scsv(test_version, true)?;

                #[rustfmt::skip]
                tracing::debug!(event_name = "tls_fallback_scsv.probe.started", protocol_version = format!("0x{test_version:04x}"), "Sending TLS_FALLBACK_SCSV ClientHello");

                stream.write_all(&client_hello_scsv).await?;

                let response = match timeout(
                    Duration::from_secs(3),
                    Self::read_tls_record(&mut stream),
                )
                .await
                {
                    Ok(response) => response?,
                    Err(_) => {
                        #[rustfmt::skip]
                        tracing::debug!(event_name = "tls_fallback_scsv.timeout", protocol_version = test_version, outcome = "inconclusive", "Timed out reading SCSV response");
                        return Ok(ScsvSupport::inconclusive());
                    }
                };

                match response {
                    Some(response) => {
                        #[rustfmt::skip]
                        tracing::debug!(event_name = "tls_fallback_scsv.response.received", response_bytes = response.len(), content_type = response.first().copied(), outcome = "received", "Received SCSV test response");

                        let support = classify_scsv_response(&response);
                        if support.supported {
                            #[rustfmt::skip]
                            tracing::info!(event_name = "tls_fallback_scsv.supported", protocol_version = test_version, outcome = "protected", "Server rejected inappropriate TLS fallback");
                        } else if support.vulnerable {
                            #[rustfmt::skip]
                            tracing::warn!(event_name = "tls_fallback_scsv.vulnerable", protocol_version = test_version, outcome = "vulnerable", "Server accepted inappropriate TLS fallback");
                        }
                        Ok(support)
                    }
                    None => {
                        #[rustfmt::skip]
                        tracing::debug!(event_name = "tls_fallback_scsv.response.empty", protocol_version = test_version, outcome = "inconclusive", reason = "empty_or_truncated", "SCSV test response was empty or truncated");
                        Ok(ScsvSupport::inconclusive())
                    }
                }
            }
            Err(_) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "tls_fallback_scsv.connect.failed", error_type = "transport", protocol_version = test_version, outcome = "inconclusive", "Failed to connect for SCSV probe");
                Ok(ScsvSupport::inconclusive())
            }
        }
    }
}

/// Aggregate per-IP SCSV results into a single verdict.
///
/// Precedence (S5 fix): if any IP was inconclusive the aggregate is inconclusive;
/// otherwise, if any IP does not support SCSV the aggregate is not_supported;
/// otherwise all IPs support it. Previously `!all_support` won over `inconclusive`,
/// yielding false-positive "fallback vulnerability" verdicts when a single probe
/// was inconclusive alongside a not_supported IP.
fn aggregate_scsv_support(all_support: bool, inconclusive: bool) -> ScsvSupport {
    if inconclusive {
        ScsvSupport::inconclusive()
    } else if !all_support {
        ScsvSupport::not_supported()
    } else {
        ScsvSupport::supported()
    }
}

fn scsv_ip_outcome(support: ScsvSupport) -> &'static str {
    if support.inconclusive {
        "inconclusive"
    } else if support.not_applicable {
        "not_applicable"
    } else if support.vulnerable {
        "vulnerable"
    } else if support.supported {
        "protected"
    } else {
        "not_supported"
    }
}

fn classify_scsv_response(response: &[u8]) -> ScsvSupport {
    if response.len() < 5 {
        return ScsvSupport::inconclusive();
    }

    let record_len = usize::from(u16::from_be_bytes([response[3], response[4]]));
    if response.len() != 5 + record_len {
        return ScsvSupport::inconclusive();
    }

    if response.first() != Some(&CONTENT_TYPE_ALERT) {
        return ScsvSupport::not_supported();
    }
    if record_len != 2 {
        return ScsvSupport::inconclusive();
    }
    match response[6] {
        0x56 => ScsvSupport::supported(),
        _ => ScsvSupport::not_supported(),
    }
}

impl FallbackScsvTester<'_> {
    async fn read_tls_record(
        stream: &mut tokio::net::TcpStream,
    ) -> std::io::Result<Option<Vec<u8>>> {
        let mut header = [0u8; 5];
        if stream.read_exact(&mut header).await.is_err() {
            return Ok(None);
        }

        let Some(total_len) = crate::protocols::tls_record::total_len(&header) else {
            return Ok(None);
        };
        let mut response = vec![0u8; total_len];
        response[..TLS_RECORD_HEADER_SIZE].copy_from_slice(&header);
        if stream
            .read_exact(&mut response[TLS_RECORD_HEADER_SIZE..])
            .await
            .is_err()
        {
            return Ok(None);
        }

        Ok(Some(response))
    }

    pub(super) fn baseline_fallback_accepted(
        &self,
        read_result: std::result::Result<
            std::result::Result<usize, std::io::Error>,
            tokio::time::error::Elapsed,
        >,
        buffer: &[u8],
    ) -> bool {
        match read_result {
            Ok(Ok(n)) if n > 0 => {
                if n < 5 {
                    return false;
                }
                let Some(record_len) = buffer
                    .get(3..5)
                    .and_then(|bytes| <[u8; 2]>::try_from(bytes).ok())
                    .map(u16::from_be_bytes)
                else {
                    return false;
                };
                let record_len = record_len as usize;
                if buffer.first() == Some(&CONTENT_TYPE_ALERT) {
                    return false;
                }
                5 + record_len <= n
            }
            _ => false,
        }
    }

    pub(super) fn baseline_fallback_accepted_record(
        &self,
        read_result: std::result::Result<
            std::result::Result<Option<Vec<u8>>, std::io::Error>,
            tokio::time::error::Elapsed,
        >,
    ) -> bool {
        match read_result {
            Ok(Ok(Some(buffer))) => self.baseline_fallback_accepted(Ok(Ok(buffer.len())), &buffer),
            _ => false,
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::test_support::example_com_target;
    use std::{
        io::Write,
        sync::{Arc, Mutex},
    };
    use tracing::instrument::WithSubscriber;
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone)]
    struct Output(Arc<Mutex<Vec<u8>>>);

    struct Writer(Arc<Mutex<Vec<u8>>>);

    impl Write for Writer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .map_err(|_| std::io::Error::other("test log buffer lock poisoned"))?
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Output {
        type Writer = Writer;

        fn make_writer(&'a self) -> Self::Writer {
            Writer(Arc::clone(&self.0))
        }
    }

    fn recorded_events(output: &Output) -> Vec<serde_json::Value> {
        String::from_utf8_lossy(&output.0.lock().unwrap())
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()
    }

    fn test_subscriber(output: Output) -> impl tracing::Subscriber + Send + Sync {
        tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(output)
            .finish()
    }

    #[tokio::test]
    async fn test_scsv_all_ips_without_addresses_is_inconclusive() {
        let target = crate::utils::network::Target {
            hostname: "example.com".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        };
        let output = Output(Arc::new(Mutex::new(Vec::new())));
        let result = FallbackScsvTester::new(&target)
            .test_scsv_all_ips(0x0301)
            .with_subscriber(crate::test_tracing::dispatch(test_subscriber(
                output.clone(),
            )))
            .await
            .expect("an empty address list should produce an inconclusive result");

        assert!(result.inconclusive);
        assert!(!result.supported);
        assert!(!result.vulnerable);
        assert!(recorded_events(&output).iter().any(|event| {
            event["fields"]["event_name"] == "tls_fallback_scsv.completed"
                && event["fields"]["reason"] == "no_socket_addresses"
        }));
    }

    #[tokio::test]
    async fn test_scsv_all_ips_preserves_inconclusive_reconnect_failure() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept should succeed");
            drop(listener);
            FallbackScsvTester::read_tls_record(&mut socket)
                .await
                .expect("baseline ClientHello should be read")
                .expect("baseline ClientHello should be complete");
            socket
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x01, 0x02])
                .await
                .expect("baseline response should be sent");
        });
        let target = crate::utils::network::Target::with_ips(
            "example.com".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");
        let output = Output(Arc::new(Mutex::new(Vec::new())));

        let result = FallbackScsvTester::new(&target)
            .test_scsv_all_ips(0x0301)
            .with_subscriber(crate::test_tracing::dispatch(test_subscriber(
                output.clone(),
            )))
            .await
            .expect("a failed reconnect should yield an inconclusive aggregate");
        server.await.expect("mock server should finish");

        assert!(result.inconclusive);
        assert!(!result.supported);
        assert!(!result.vulnerable);
        assert!(recorded_events(&output).iter().any(|event| {
            event["fields"]["event_name"] == "tls_fallback_scsv.ip.completed"
                && event["fields"]["outcome"] == "inconclusive"
        }));
    }

    #[tokio::test]
    async fn test_scsv_closes_the_baseline_before_probing_a_serial_server() {
        use tokio::io::AsyncReadExt;

        // Serves one connection at a time, like `openssl s_server`: the SCSV
        // probe is only accepted once the baseline connection is closed.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        let server = tokio::spawn(async move {
            let (mut baseline, _) = listener.accept().await.expect("baseline accept");
            FallbackScsvTester::read_tls_record(&mut baseline)
                .await
                .expect("baseline ClientHello should be read")
                .expect("baseline ClientHello should be complete");
            baseline
                .write_all(&[0x16, 0x03, 0x02, 0x00, 0x01, 0x02])
                .await
                .expect("baseline response should be sent");
            let mut rest = Vec::new();
            let _ = baseline.read_to_end(&mut rest).await;
            let (mut probe, _) = listener.accept().await.expect("SCSV accept");
            FallbackScsvTester::read_tls_record(&mut probe)
                .await
                .expect("SCSV ClientHello should be read")
                .expect("SCSV ClientHello should be complete");
            probe
                .write_all(&[0x15, 0x03, 0x02, 0x00, 0x02, 0x02, 0x56])
                .await
                .expect("inappropriate_fallback alert should be sent");
        });
        let target = crate::utils::network::Target::with_ips(
            "example.com".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");

        let result = FallbackScsvTester::new(&target)
            .test_scsv_on_ip(0x0302, addr)
            .await
            .expect("the serial server should answer both probes");
        server.await.expect("mock server should finish");

        assert!(result.supported);
        assert!(!result.inconclusive);
        assert!(!result.vulnerable);
    }

    #[tokio::test]
    async fn test_scsv_connection_refusal_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        drop(listener);

        let target = crate::utils::network::Target::with_ips(
            "example.com".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");
        let result = FallbackScsvTester::new(&target)
            .test_scsv_on_ip(0x0301, addr)
            .await
            .expect("connection refusal should not fail the probe");

        assert!(result.inconclusive);
        assert!(!result.supported);
        assert!(!result.vulnerable);
    }

    #[tokio::test]
    async fn test_scsv_baseline_without_response_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept should succeed");
            FallbackScsvTester::read_tls_record(&mut socket)
                .await
                .expect("baseline ClientHello should be read")
                .expect("baseline ClientHello should be complete");
        });
        let target = crate::utils::network::Target::with_ips(
            "example.com".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");
        let output = Output(Arc::new(Mutex::new(Vec::new())));

        let result = FallbackScsvTester::new(&target)
            .test_scsv_on_ip(0x0301, addr)
            .with_subscriber(crate::test_tracing::dispatch(test_subscriber(
                output.clone(),
            )))
            .await
            .expect("missing baseline response should not fail the probe");
        server.await.expect("mock server should finish");

        assert!(result.inconclusive);
        assert!(!result.supported);
        assert!(!result.vulnerable);
        assert!(recorded_events(&output).iter().any(|event| {
            event["fields"]["event_name"] == "tls_fallback_scsv.baseline.completed"
                && event["fields"]["reason"] == "baseline_not_accepted"
        }));
    }

    #[tokio::test]
    async fn test_scsv_on_ip_classifies_server_alert_as_protected() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        let server = tokio::spawn(async move {
            for response in [
                [0x16, 0x03, 0x03, 0x00, 0x01, 0x02].as_slice(),
                [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x56].as_slice(),
            ] {
                let (mut socket, _) = listener.accept().await.expect("accept should succeed");
                let mut header = [0; TLS_RECORD_HEADER_SIZE];
                socket
                    .read_exact(&mut header)
                    .await
                    .expect("client hello header should arrive");
                let body_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
                let mut body = vec![0; body_len];
                socket
                    .read_exact(&mut body)
                    .await
                    .expect("client hello body should arrive");
                socket
                    .write_all(response)
                    .await
                    .expect("fixture response should be sent");
            }
        });

        let target = crate::utils::network::Target::with_ips(
            "example.com".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");
        let result = FallbackScsvTester::new(&target)
            .test_scsv_on_ip(0x0301, addr)
            .await
            .expect("successful probe should return a result");

        server.await.expect("fixture task should complete");
        assert!(result.supported);
        assert!(!result.vulnerable);
        assert!(!result.inconclusive);
    }

    #[tokio::test]
    async fn test_scsv_all_ips_logs_server_that_accepts_downgrade() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        let server = tokio::spawn(async move {
            for response in [
                [0x16, 0x03, 0x03, 0x00, 0x01, 0x02].as_slice(),
                [0x17, 0x03, 0x03, 0x00, 0x01, 0x00].as_slice(),
            ] {
                let (mut socket, _) = listener.accept().await.expect("accept should succeed");
                FallbackScsvTester::read_tls_record(&mut socket)
                    .await
                    .expect("ClientHello should be readable")
                    .expect("ClientHello should be complete");
                socket
                    .write_all(response)
                    .await
                    .expect("fixture response should be sent");
            }
        });
        let target = crate::utils::network::Target::with_ips(
            "example.com".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");
        let output = Output(Arc::new(Mutex::new(Vec::new())));

        let result = FallbackScsvTester::new(&target)
            .test_scsv_all_ips(0x0301)
            .with_subscriber(crate::test_tracing::dispatch(test_subscriber(
                output.clone(),
            )))
            .await
            .expect("accepted downgrade should return a vulnerability result");
        server.await.expect("fixture task should complete");

        assert!(result.vulnerable);
        assert!(result.accepts_downgrade);
        assert!(!result.inconclusive);
        assert!(recorded_events(&output).iter().any(|event| {
            event["fields"]["event_name"] == "tls_fallback_scsv.ip.completed"
                && event["fields"]["outcome"] == "vulnerable"
        }));
    }

    #[tokio::test]
    async fn test_scsv_all_ips_reports_not_supported_for_non_alert_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        let server = tokio::spawn(async move {
            for response in [
                [0x16, 0x03, 0x03, 0x00, 0x01, 0x02].as_slice(),
                [0x17, 0x03, 0x03, 0x00, 0x01, 0x00].as_slice(),
            ] {
                let (mut socket, _) = listener.accept().await.expect("accept should succeed");
                FallbackScsvTester::read_tls_record(&mut socket)
                    .await
                    .expect("ClientHello should be readable")
                    .expect("ClientHello should be complete");
                socket
                    .write_all(response)
                    .await
                    .expect("fixture response should be sent");
            }
        });
        let target = crate::utils::network::Target::with_ips(
            "example.com".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");
        let output = Output(Arc::new(Mutex::new(Vec::new())));

        let result = FallbackScsvTester::new(&target)
            .test_scsv_all_ips(0x0301)
            .with_subscriber(crate::test_tracing::dispatch(test_subscriber(
                output.clone(),
            )))
            .await
            .expect("non-alert response should return a not-supported result");
        server.await.expect("fixture task should complete");

        assert!(!result.supported);
        assert!(result.vulnerable);
        assert!(!result.inconclusive);
        assert!(recorded_events(&output).iter().any(|event| {
            event["fields"]["event_name"] == "tls_fallback_scsv.ip.completed"
                && event["fields"]["outcome"] == "vulnerable"
        }));
    }

    #[tokio::test]
    async fn test_scsv_on_ip_empty_probe_response_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        let server = tokio::spawn(async move {
            for response in [Some([0x16, 0x03, 0x03, 0x00, 0x01, 0x02].as_slice()), None] {
                let (mut socket, _) = listener.accept().await.expect("accept should succeed");
                FallbackScsvTester::read_tls_record(&mut socket)
                    .await
                    .expect("client hello should be readable")
                    .expect("client hello should be complete");
                if let Some(response) = response {
                    socket
                        .write_all(response)
                        .await
                        .expect("baseline response should be sent");
                }
            }
        });
        let target = crate::utils::network::Target::with_ips(
            "example.com".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");
        let output = Output(Arc::new(Mutex::new(Vec::new())));

        let result = FallbackScsvTester::new(&target)
            .test_scsv_on_ip(0x0301, addr)
            .with_subscriber(crate::test_tracing::dispatch(test_subscriber(
                output.clone(),
            )))
            .await
            .expect("empty probe response should produce an inconclusive result");
        server.await.expect("mock server should finish");

        assert!(result.inconclusive);
        assert!(!result.supported);
        assert!(!result.vulnerable);
        assert!(recorded_events(&output).iter().any(|event| {
            event["fields"]["event_name"] == "tls_fallback_scsv.response.empty"
                && event["fields"]["outcome"] == "inconclusive"
        }));
    }

    #[tokio::test]
    async fn test_scsv_on_ip_malformed_probe_record_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        let server = tokio::spawn(async move {
            for response in [
                [0x16, 0x03, 0x03, 0x00, 0x01, 0x02].as_slice(),
                [0x15, 0x03, 0x03, 0x00, 0x01, 0x02].as_slice(),
            ] {
                let (mut socket, _) = listener.accept().await.expect("accept should succeed");
                FallbackScsvTester::read_tls_record(&mut socket)
                    .await
                    .expect("ClientHello should be readable")
                    .expect("ClientHello should be complete");
                socket
                    .write_all(response)
                    .await
                    .expect("fixture response should be sent");
            }
        });
        let target = crate::utils::network::Target::with_ips(
            "example.com".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");

        let result = FallbackScsvTester::new(&target)
            .test_scsv_on_ip(0x0301, addr)
            .await
            .expect("malformed SCSV response should be inconclusive");
        server.await.expect("fixture task should complete");

        assert!(result.inconclusive);
        assert!(!result.supported);
        assert!(!result.vulnerable);
    }

    #[tokio::test]
    async fn test_scsv_on_ip_probe_timeout_is_inconclusive_and_logged() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        let server = tokio::spawn(async move {
            for response in [
                [0x16, 0x03, 0x03, 0x00, 0x01, 0x02].as_slice(),
                &[] as &[u8],
            ] {
                let (mut socket, _) = listener.accept().await.expect("accept should succeed");
                FallbackScsvTester::read_tls_record(&mut socket)
                    .await
                    .expect("ClientHello should be readable")
                    .expect("ClientHello should be complete");
                if !response.is_empty() {
                    socket
                        .write_all(response)
                        .await
                        .expect("baseline response should be sent");
                } else {
                    std::future::pending::<()>().await;
                }
            }
        });
        let target = crate::utils::network::Target::with_ips(
            "example.com".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");
        let output = Output(Arc::new(Mutex::new(Vec::new())));

        let result = FallbackScsvTester::new(&target)
            .test_scsv_on_ip(0x0301, addr)
            .with_subscriber(crate::test_tracing::dispatch(test_subscriber(
                output.clone(),
            )))
            .await
            .expect("a probe timeout should produce an inconclusive result");
        server.abort();

        assert!(result.inconclusive);
        assert!(!result.supported);
        assert!(!result.vulnerable);
        let events = recorded_events(&output);
        assert!(
            events.iter().any(|event| {
                event["fields"]["event_name"] == "tls_fallback_scsv.timeout"
                    && event["fields"]["outcome"] == "inconclusive"
            }),
            "unexpected probe events: {events:?}"
        );
    }

    #[test]
    fn test_aggregate_scsv_inconclusive_wins_over_not_supported() {
        // Regression test for S5: a single inconclusive probe must not be
        // overridden by another IP that returned not_supported. Reporting
        // a downgrade vulnerability without conclusive evidence is a false
        // positive in a security scanner.
        let result =
            aggregate_scsv_support(/*all_support=*/ false, /*inconclusive=*/ true);
        assert!(
            result.inconclusive,
            "inconclusive must win when at least one IP was inconclusive"
        );
        assert!(!result.vulnerable, "inconclusive must not imply vulnerable");
    }

    #[test]
    fn test_aggregate_scsv_all_supported() {
        let result = aggregate_scsv_support(true, false);
        assert!(result.supported);
        assert!(!result.vulnerable);
        assert!(!result.inconclusive);
    }

    #[test]
    fn test_aggregate_scsv_not_supported_when_no_inconclusive() {
        let result = aggregate_scsv_support(false, false);
        assert!(!result.supported);
        assert!(result.vulnerable);
        assert!(result.accepts_downgrade);
    }

    #[test]
    fn test_scsv_ip_outcome_reports_each_state_and_invalid_fallback() {
        assert_eq!(scsv_ip_outcome(ScsvSupport::inconclusive()), "inconclusive");
        assert_eq!(
            scsv_ip_outcome(ScsvSupport::not_applicable()),
            "not_applicable"
        );
        assert_eq!(scsv_ip_outcome(ScsvSupport::not_supported()), "vulnerable");
        assert_eq!(scsv_ip_outcome(ScsvSupport::supported()), "protected");
        assert_eq!(
            scsv_ip_outcome(ScsvSupport {
                supported: false,
                vulnerable: false,
                accepts_downgrade: false,
                inconclusive: false,
                not_applicable: false,
            }),
            "not_supported"
        );
    }

    #[test]
    fn test_classify_scsv_response_rejects_truncated_non_alert_record() {
        let response = [0x16, 0x03, 0x03, 0x00, 0x10, 0x02];
        let result = classify_scsv_response(&response);
        assert!(result.inconclusive);
        assert!(!result.vulnerable);
    }

    #[test]
    fn test_classify_scsv_response_accepts_complete_non_alert_record() {
        let response = [0x16, 0x03, 0x03, 0x00, 0x01, 0x02];
        let result = classify_scsv_response(&response);
        assert!(result.vulnerable);
        assert!(!result.inconclusive);
    }

    #[test]
    fn test_classify_scsv_response_covers_malformed_and_alert_variants() {
        assert!(classify_scsv_response(&[]).inconclusive);
        assert!(classify_scsv_response(&[0x15, 0x03, 0x03, 0x00, 0x02]).inconclusive);
        assert!(classify_scsv_response(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02]).inconclusive);
        assert!(classify_scsv_response(&[0x15, 0x03, 0x03, 0x00, 0x01, 0x02]).inconclusive);
        assert!(classify_scsv_response(&[0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x56]).vulnerable);
        assert!(classify_scsv_response(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00]).vulnerable);
        assert!(classify_scsv_response(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x56]).supported);
        assert!(
            classify_scsv_response(&[0x15, 0x03, 0x03, 0x00, 0x03, 0x02, 0x56, 0x00]).inconclusive
        );
    }

    #[test]
    fn test_baseline_fallback_accepted_rejects_truncated_alert() {
        let target = example_com_target();
        let tester = FallbackScsvTester::new(&target);

        let buffer = [CONTENT_TYPE_ALERT, 0x03, 0x03, 0x00, 0x02, 0x02];
        let accepted = tester.baseline_fallback_accepted(Ok(Ok(6)), &buffer);
        assert!(!accepted);
    }

    #[test]
    fn test_baseline_fallback_accepted_rejects_alert_record() {
        let target = example_com_target();
        let tester = FallbackScsvTester::new(&target);

        let mut buffer = [0u8; 7];
        buffer[0] = CONTENT_TYPE_ALERT;
        buffer[3] = 0x00;
        buffer[4] = 0x02;
        assert!(!tester.baseline_fallback_accepted(Ok(Ok(7)), &buffer));
    }

    #[test]
    fn test_baseline_fallback_accepted_rejects_truncated_non_alert_record() {
        let target = example_com_target();
        let tester = FallbackScsvTester::new(&target);

        let buffer = [0x16, 0x03, 0x03, 0x00, 0x10, 0x02];
        assert!(!tester.baseline_fallback_accepted(Ok(Ok(6)), &buffer));
    }

    #[tokio::test]
    async fn test_baseline_fallback_accepted_rejects_short_reads_and_transport_errors() {
        let target = example_com_target();
        let tester = FallbackScsvTester::new(&target);
        let buffer = [0x16, 0x03, 0x03, 0x00, 0x01, 0x02];
        let timeout = tokio::time::timeout(Duration::ZERO, std::future::pending::<()>())
            .await
            .expect_err("pending future should time out");

        assert!(!tester.baseline_fallback_accepted(Ok(Ok(0)), &buffer));
        assert!(!tester.baseline_fallback_accepted(Ok(Ok(4)), &buffer));
        assert!(!tester.baseline_fallback_accepted(Ok(Ok(5)), &buffer));
        assert!(!tester.baseline_fallback_accepted(Ok(Ok(5)), &[0x16, 0x03, 0x03, 0x00]));
        assert!(
            !tester
                .baseline_fallback_accepted(Ok(Err(std::io::Error::other("read failed"))), &buffer)
        );
        assert!(!tester.baseline_fallback_accepted(Err(timeout), &buffer));
    }

    #[tokio::test]
    async fn test_baseline_fallback_accepted_record_rejects_empty_and_failed_reads() {
        let target = example_com_target();
        let tester = FallbackScsvTester::new(&target);
        let timeout = tokio::time::timeout(Duration::ZERO, std::future::pending::<()>())
            .await
            .expect_err("pending future should time out");

        assert!(!tester.baseline_fallback_accepted_record(Ok(Ok(None))));
        assert!(
            !tester
                .baseline_fallback_accepted_record(Ok(Err(std::io::Error::other("read failed"))))
        );
        assert!(!tester.baseline_fallback_accepted_record(Err(timeout)));
    }

    #[tokio::test]
    async fn test_scsv_on_ip_rejects_trailing_bytes_in_alert() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept should succeed");
            let mut buffer = vec![0u8; 4096];
            let _ = socket.read(&mut buffer).await.expect("read should succeed");
            let _ = socket
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46, 0x00])
                .await;
        });

        let target = crate::utils::network::Target::with_ips(
            "example.com".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .unwrap();
        let tester = FallbackScsvTester::new(&target);

        let result = tester
            .test_scsv_on_ip(0x0301, addr)
            .await
            .expect("probe should return a result");
        assert!(result.inconclusive);
    }

    #[tokio::test]
    async fn test_read_tls_record_handles_fragmented_alert() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept should succeed");
            let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x56];
            let _ = socket.write_all(&alert[..4]).await;
            socket.flush().await.expect("flush first fragment");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let _ = socket.write_all(&alert[4..]).await;
            socket.flush().await.expect("flush second fragment");
        });

        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect should succeed");
        let record = FallbackScsvTester::read_tls_record(&mut stream)
            .await
            .expect("read should succeed")
            .expect("record should be complete");
        assert_eq!(record, vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x56]);
    }

    #[tokio::test]
    async fn test_read_tls_record_returns_none_when_peer_closes_before_header() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept should succeed");
            drop(socket);
        });

        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect should succeed");
        let record = FallbackScsvTester::read_tls_record(&mut stream)
            .await
            .expect("peer EOF before the header should be handled as incomplete data");
        server.await.expect("mock server should finish");

        assert_eq!(record, None);
    }

    #[tokio::test]
    async fn test_read_tls_record_returns_none_when_peer_closes_mid_record() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept should succeed");
            socket
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02])
                .await
                .expect("partial record should be sent");
        });

        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect should succeed");
        let record = FallbackScsvTester::read_tls_record(&mut stream)
            .await
            .expect("peer EOF should be handled as an incomplete record");
        server.await.expect("mock server should finish");

        assert_eq!(record, None);
    }

    #[tokio::test]
    async fn test_read_tls_record_rejects_oversized_record_before_reading_body() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept should succeed");
            socket
                .write_all(&[0x15, 0x03, 0x03, 0xff, 0xff])
                .await
                .expect("oversized record header should be sent");
        });

        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect should succeed");
        let record = FallbackScsvTester::read_tls_record(&mut stream)
            .await
            .expect("oversized record should be rejected without a transport error");
        server.await.expect("mock server should finish");

        assert_eq!(record, None);
    }

    #[tokio::test]
    async fn test_scsv_all_ips_reports_protection_after_alert_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        let server = tokio::spawn(async move {
            for response in [
                [0x16, 0x03, 0x03, 0x00, 0x01, 0x02].as_slice(),
                [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x56].as_slice(),
            ] {
                let (mut socket, _) = listener.accept().await.expect("accept should succeed");
                FallbackScsvTester::read_tls_record(&mut socket)
                    .await
                    .expect("ClientHello read should succeed")
                    .expect("ClientHello record should be complete");
                socket
                    .write_all(response)
                    .await
                    .expect("mock response should be sent");
            }
        });

        let target = crate::utils::network::Target::with_ips(
            "example.com".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");
        let tester = FallbackScsvTester::new(&target);
        let output = Output(Arc::new(Mutex::new(Vec::new())));

        let result = tester
            .test_scsv_all_ips(0x0301)
            .with_subscriber(crate::test_tracing::dispatch(test_subscriber(
                output.clone(),
            )))
            .await
            .expect("probe should return a result");
        server.await.expect("mock server should finish");

        assert!(result.supported);
        assert!(!result.inconclusive);
        assert!(!result.vulnerable);
        let events = recorded_events(&output);
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "tls_fallback_scsv.supported"
                && event["fields"]["outcome"] == "protected"
        }));
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "tls_fallback_scsv.ip.completed"
                && event["fields"]["outcome"] == "protected"
        }));
    }

    #[tokio::test]
    async fn test_scsv_all_ips_reports_a_vulnerable_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        let server = tokio::spawn(async move {
            for response in [
                [0x16, 0x03, 0x03, 0x00, 0x01, 0x02].as_slice(),
                [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x56].as_slice(),
                [0x16, 0x03, 0x03, 0x00, 0x01, 0x02].as_slice(),
                [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00].as_slice(),
            ] {
                let (mut socket, _) = listener.accept().await.expect("accept should succeed");
                FallbackScsvTester::read_tls_record(&mut socket)
                    .await
                    .expect("ClientHello read should succeed")
                    .expect("ClientHello record should be complete");
                socket
                    .write_all(response)
                    .await
                    .expect("mock response should be sent");
            }
        });

        let target = crate::utils::network::Target::with_ips(
            "example.com".to_string(),
            addr.port(),
            vec![addr.ip(), addr.ip()],
        )
        .expect("test target should be valid");
        let output = Output(Arc::new(Mutex::new(Vec::new())));
        let result = FallbackScsvTester::new(&target)
            .test_scsv_all_ips(0x0301)
            .with_subscriber(crate::test_tracing::dispatch(test_subscriber(
                output.clone(),
            )))
            .await
            .expect("all-address probe should return an aggregate result");
        server.await.expect("mock server should finish");

        assert!(result.vulnerable);
        assert!(!result.inconclusive);
        assert!(!result.supported);
        assert!(recorded_events(&output).iter().any(|event| {
            event["fields"]["event_name"] == "tls_fallback_scsv.vulnerable"
                && event["fields"]["outcome"] == "vulnerable"
        }));
    }

    #[tokio::test]
    async fn test_scsv_on_ip_reports_downgrade_when_server_accepts_fallback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        let server = tokio::spawn(async move {
            let accepted_record = [0x16, 0x03, 0x03, 0x00, 0x01, 0x02];
            for response in [accepted_record.as_slice(), accepted_record.as_slice()] {
                let (mut socket, _) = listener.accept().await.expect("accept should succeed");
                FallbackScsvTester::read_tls_record(&mut socket)
                    .await
                    .expect("ClientHello read should succeed")
                    .expect("ClientHello should be complete");
                socket
                    .write_all(response)
                    .await
                    .expect("server response should send");
            }
        });
        let target = crate::utils::network::Target::with_ips(
            "example.com".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");

        let result = FallbackScsvTester::new(&target)
            .test_scsv_on_ip(0x0301, addr)
            .await
            .expect("probe should return a result");
        server.await.expect("mock server should finish");

        assert!(result.vulnerable);
        assert!(result.accepts_downgrade);
        assert!(!result.inconclusive);
    }

    #[tokio::test]
    async fn test_scsv_on_ip_is_inconclusive_when_reconnect_fails() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept should succeed");
            FallbackScsvTester::read_tls_record(&mut socket)
                .await
                .expect("baseline ClientHello should be read")
                .expect("baseline ClientHello should be complete");
            socket
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x01, 0x02])
                .await
                .expect("baseline response should be sent");
        });
        let target = crate::utils::network::Target::with_ips(
            "example.com".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");

        let result = FallbackScsvTester::new(&target)
            .test_scsv_on_ip(0x0301, addr)
            .await
            .expect("failed reconnect should be inconclusive");
        server.await.expect("mock server should finish");

        assert!(result.inconclusive);
        assert!(!result.vulnerable);
    }

    #[tokio::test]
    async fn test_scsv_on_ip_is_inconclusive_when_probe_peer_closes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        let server = tokio::spawn(async move {
            let accepted_record = [0x16, 0x03, 0x03, 0x00, 0x01, 0x02];
            for response in [Some(accepted_record.as_slice()), None] {
                let (mut socket, _) = listener.accept().await.expect("accept should succeed");
                FallbackScsvTester::read_tls_record(&mut socket)
                    .await
                    .expect("ClientHello should be read")
                    .expect("ClientHello should be complete");
                if let Some(response) = response {
                    socket
                        .write_all(response)
                        .await
                        .expect("baseline response should be sent");
                }
            }
        });
        let target = crate::utils::network::Target::with_ips(
            "example.com".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");

        let result = FallbackScsvTester::new(&target)
            .test_scsv_on_ip(0x0301, addr)
            .await
            .expect("closed probe peer should be inconclusive");
        server.await.expect("mock server should finish");

        assert!(result.inconclusive);
        assert!(!result.vulnerable);
    }

    #[tokio::test]
    async fn test_scsv_on_ip_is_inconclusive_when_probe_response_times_out() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        tokio::spawn(async move {
            let (mut baseline, _) = listener
                .accept()
                .await
                .expect("baseline accept should succeed");
            FallbackScsvTester::read_tls_record(&mut baseline)
                .await
                .expect("baseline ClientHello should be read")
                .expect("baseline ClientHello should be complete");
            baseline
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x01, 0x02])
                .await
                .expect("baseline response should be sent");
            drop(baseline);

            let (mut probe, _) = listener
                .accept()
                .await
                .expect("probe accept should succeed");
            FallbackScsvTester::read_tls_record(&mut probe)
                .await
                .expect("probe ClientHello should be read")
                .expect("probe ClientHello should be complete");
            std::future::pending::<()>().await;
        });
        let target = crate::utils::network::Target::with_ips(
            "example.com".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");

        let result = FallbackScsvTester::new(&target)
            .test_scsv_on_ip(0x0301, addr)
            .await
            .expect("probe timeout should be an inconclusive result");

        assert!(result.inconclusive);
        assert!(!result.supported);
        assert!(!result.vulnerable);
    }

    #[tokio::test]
    async fn test_scsv_on_ip_is_inconclusive_when_baseline_peer_closes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept should succeed");
            FallbackScsvTester::read_tls_record(&mut socket)
                .await
                .expect("ClientHello read should succeed")
                .expect("ClientHello should be complete");
        });
        let target = crate::utils::network::Target::with_ips(
            "example.com".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");

        let result = FallbackScsvTester::new(&target)
            .test_scsv_on_ip(0x0301, addr)
            .await
            .expect("failed baseline should be inconclusive");
        server.await.expect("mock server should finish");

        assert!(result.inconclusive);
        assert!(!result.vulnerable);
    }
}
