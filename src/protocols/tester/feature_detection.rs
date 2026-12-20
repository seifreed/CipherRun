use super::ProtocolTester;
use crate::Result;
use crate::constants::{
    BUFFER_SIZE_MAX_TLS_RECORD, CONTENT_TYPE_HANDSHAKE, HANDSHAKE_TYPE_SERVER_HELLO,
    TLS_RECORD_HEADER_SIZE,
};
use crate::protocols::{
    Protocol,
    handshake::{ClientHelloBuilder, ServerHello, ServerHelloParser},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

impl ProtocolTester {
    pub(super) async fn detect_heartbeat_extension(
        &self,
        protocol: Protocol,
    ) -> Result<Option<bool>> {
        match self.fetch_server_hello(protocol).await? {
            Some(server_hello) => Ok(server_hello.supports_heartbeat()),
            None => Ok(None),
        }
    }

    pub(super) async fn detect_session_resumption(
        &self,
        protocol: Protocol,
    ) -> (Option<bool>, Option<bool>) {
        // Session resumption is a server-level property negotiated by OpenSSL at
        // its highest supported protocol, so the probed `protocol` is
        // informational only. Delegate to the resumption tester's single-shot
        // probe, which reports (session-id caching, session tickets) and yields
        // honest `None`s on connection failure instead of a false negative.
        let _ = protocol;
        if self.test_all_ips {
            return self.detect_session_resumption_all_ips().await;
        }

        let tester = self.session_resumption_tester(self.target.clone());
        tester.quick_probe().await
    }

    fn session_resumption_tester(
        &self,
        target: crate::utils::network::Target,
    ) -> crate::protocols::session_resumption::SessionResumptionTester {
        crate::protocols::session_resumption::SessionResumptionTester::new(target)
            .with_connect_timeout(self.connect_timeout)
            .with_retry_config(self.retry_config.clone())
            .with_sni(self.sni_hostname.clone())
            .with_starttls(
                self.starttls_protocol,
                Some(self.starttls_negotiation_hostname()),
            )
            .with_starttls_server_mode(self.starttls_server_mode)
    }

    async fn detect_session_resumption_all_ips(&self) -> (Option<bool>, Option<bool>) {
        let targets = self.target.socket_addrs().into_iter().map(|addr| {
            crate::utils::network::Target::with_ips(
                self.target.hostname.clone(),
                self.target.port,
                vec![addr.ip()],
            )
        });
        Self::aggregate_session_resumption_probes(targets, |target| async move {
            self.session_resumption_tester(target).quick_probe().await
        })
        .await
    }

    async fn aggregate_session_resumption_probes<I, F, Fut>(
        targets: I,
        mut probe: F,
    ) -> (Option<bool>, Option<bool>)
    where
        I: IntoIterator<Item = crate::Result<crate::utils::network::Target>>,
        F: FnMut(crate::utils::network::Target) -> Fut,
        Fut: std::future::Future<Output = (Option<bool>, Option<bool>)>,
    {
        let mut caching = ProbeAggregate::default();
        let mut tickets = ProbeAggregate::default();

        for target in targets {
            let Ok(target) = target else {
                continue;
            };

            let (probe_caching, probe_tickets) = probe(target).await;
            caching.record(probe_caching);
            tickets.record(probe_tickets);

            if caching.supported && tickets.supported {
                break;
            }
        }

        (caching.result(), tickets.result())
    }

    pub(super) async fn detect_secure_renegotiation(
        &self,
        protocol: Protocol,
    ) -> Result<Option<bool>> {
        match self.fetch_server_hello(protocol).await? {
            Some(server_hello) => Ok(server_hello.supports_secure_renegotiation()),
            None => Ok(None),
        }
    }

    async fn fetch_server_hello(&self, protocol: Protocol) -> Result<Option<ServerHello>> {
        if self.test_all_ips {
            for addr in self.target.socket_addrs() {
                if let Some(server_hello) = self.fetch_server_hello_addr(protocol, addr).await? {
                    return Ok(Some(server_hello));
                }
            }
            return Ok(None);
        }

        let addr = self
            .target
            .socket_addrs()
            .first()
            .copied()
            .ok_or(crate::TlsError::NoSocketAddresses)?;
        self.fetch_server_hello_addr(protocol, addr).await
    }

    async fn fetch_server_hello_addr(
        &self,
        protocol: Protocol,
        addr: std::net::SocketAddr,
    ) -> Result<Option<ServerHello>> {
        let mut stream = match crate::utils::network::connect_with_timeout(
            addr,
            self.connect_timeout,
            self.retry_config.as_ref(),
        )
        .await
        {
            Ok(s) => s,
            Err(_) => return Ok(None),
        };

        if self.use_rdp
            && crate::protocols::rdp::RdpPreamble::send(&mut stream)
                .await
                .is_err()
        {
            return Ok(None);
        }

        if let Some(starttls_proto) = self.starttls_protocol {
            let negotiator = crate::starttls::protocols::get_negotiator(
                starttls_proto,
                self.starttls_negotiation_hostname(),
                self.starttls_server_mode,
            );
            if crate::starttls::protocols::negotiate_starttls_with_timeout(
                negotiator.as_ref(),
                &mut stream,
                self.read_timeout,
            )
            .await
            .is_err()
            {
                return Ok(None);
            }
        }

        let mut builder = ClientHelloBuilder::new(protocol);
        builder.add_ciphers(&super::probing::feature_probe_ciphers());
        let sni_hostname = crate::utils::network::sni_hostname_for_target(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );
        let client_hello = builder.build_with_defaults(sni_hostname.as_deref())?;

        let response = match timeout(self.read_timeout, async {
            stream.write_all(&client_hello).await?;
            Ok::<_, std::io::Error>(self.read_server_hello_response(&mut stream).await)
        })
        .await
        {
            Ok(Ok(Some(resp))) => resp,
            _ => return Ok(None),
        };

        // A successfully-read record that is not a parseable ServerHello (e.g. a
        // TLS alert refusing the offered ciphers, or a truncated/odd handshake)
        // means the feature (heartbeat / secure renegotiation) status is simply
        // unknown for this probe — it must NOT propagate as a fatal error. Earlier
        // this returned `ServerHelloParser::parse(..).map(Some)`, so an alert
        // response (<43 bytes) surfaced as "ServerHello too short" and, via
        // detect_heartbeat_extension -> test_protocol -> test_all_protocols
        // (which propagates the first error), aborted the ENTIRE protocol
        // enumeration and the whole vulnerability phase (0 results).
        match ServerHelloParser::parse(&response) {
            Ok(server_hello) => Ok(Some(server_hello)),
            Err(_) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "protocol.feature_detection.parse_failed", outcome = "unknown", "Non-ServerHello response during feature detection");
                Ok(None)
            }
        }
    }

    async fn read_server_hello_response<S>(&self, stream: &mut S) -> Option<Vec<u8>>
    where
        S: AsyncRead + Unpin,
    {
        let first_record = Self::read_tls_record(stream).await?;

        let Some(server_hello_payload_len) = Self::server_hello_payload_len(&first_record) else {
            return Some(first_record);
        };

        let first_payload = &first_record[5..];
        if first_payload.len() >= server_hello_payload_len {
            return Some(first_record);
        }
        if server_hello_payload_len > BUFFER_SIZE_MAX_TLS_RECORD {
            return None;
        }

        let mut handshake = first_payload.to_vec();
        while handshake.len() < server_hello_payload_len {
            let record = Self::read_tls_record(stream).await?;
            if record.first() != Some(&CONTENT_TYPE_HANDSHAKE) {
                return None;
            }
            let remaining = server_hello_payload_len - handshake.len();
            let payload = &record[5..];
            handshake.extend_from_slice(&payload[..payload.len().min(remaining)]);
        }

        let record_len = handshake.len() as u16;
        let mut response = Vec::with_capacity(5 + handshake.len());
        response.extend_from_slice(&first_record[..3]);
        response.extend_from_slice(&record_len.to_be_bytes());
        response.extend_from_slice(&handshake);
        Some(response)
    }

    async fn read_tls_record<S>(stream: &mut S) -> Option<Vec<u8>>
    where
        S: AsyncRead + Unpin,
    {
        let mut header = [0u8; 5];
        if stream.read_exact(&mut header).await.is_err() {
            return None;
        }

        let total_len = crate::protocols::tls_record::total_len(&header)?;

        let mut record = vec![0u8; total_len];
        record[..TLS_RECORD_HEADER_SIZE].copy_from_slice(&header);
        if stream
            .read_exact(&mut record[TLS_RECORD_HEADER_SIZE..])
            .await
            .is_err()
        {
            return None;
        }
        Some(record)
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    fn server_hello_payload_len(record: &[u8]) -> Option<usize> {
        if record.first() != Some(&CONTENT_TYPE_HANDSHAKE)
            || record.get(5) != Some(&HANDSHAKE_TYPE_SERVER_HELLO)
        {
            return None;
        }
        let length = record.get(6..9)?;
        let [high, mid, low] = [length[0], length[1], length[2]];
        let body_len = ((high as usize) << 16) | ((mid as usize) << 8) | low as usize;
        // The decoded length is 24-bit, so adding the 4-byte handshake header
        // cannot overflow `usize` on supported Rust targets.
        Some(4 + body_len)
    }
}

#[derive(Default)]
struct ProbeAggregate {
    supported: bool,
    rejected: bool,
    inconclusive: bool,
}

impl ProbeAggregate {
    fn record(&mut self, value: Option<bool>) {
        match value {
            Some(true) => self.supported = true,
            Some(false) => self.rejected = true,
            None => self.inconclusive = true,
        }
    }

    fn result(&self) -> Option<bool> {
        if self.supported {
            Some(true)
        } else if self.inconclusive {
            None
        } else if self.rejected {
            Some(false)
        } else {
            None
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{ProbeAggregate, *};
    use std::net::SocketAddr;

    fn valid_server_hello() -> Vec<u8> {
        let mut payload = vec![HANDSHAKE_TYPE_SERVER_HELLO, 0, 0, 45, 0x03, 0x03];
        payload.extend_from_slice(&[0; 32]);
        payload.extend_from_slice(&[0, 0x13, 0x01, 0, 0, 5, 0xff, 0x01, 0, 1, 0]);
        tls_record(CONTENT_TYPE_HANDSHAKE, &payload)
    }

    #[tokio::test]
    async fn session_resumption_aggregation_stops_after_both_modes_are_supported() {
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            443,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .unwrap();
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let probe_calls = calls.clone();

        // An unbuildable target is skipped, a partial result keeps probing, and
        // the loop stops as soon as both resumption modes are confirmed.
        let result = ProtocolTester::aggregate_session_resumption_probes(
            [
                Err(crate::TlsError::Other("unbuildable target".to_string())),
                Ok(target.clone()),
                Ok(target.clone()),
                Ok(target),
            ],
            move |_| {
                let call = probe_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                std::future::ready((Some(true), Some(call > 0)))
            },
        )
        .await;

        assert_eq!(result, (Some(true), Some(true)));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    async fn local_server(response: Vec<u8>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local address should exist");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept should succeed");
            let mut client_hello = [0; 4096];
            let bytes_read = stream
                .read(&mut client_hello)
                .await
                .expect("ClientHello should be read");
            assert!(bytes_read > 0, "ClientHello should not be empty");
            stream
                .write_all(&response)
                .await
                .expect("response should be sent");
        });
        (addr, server)
    }

    fn tls_record(content_type: u8, payload: &[u8]) -> Vec<u8> {
        let length = u16::try_from(payload.len()).expect("test record should fit TLS length");
        let mut record = vec![content_type, 0x03, 0x03];
        record.extend_from_slice(&length.to_be_bytes());
        record.extend_from_slice(payload);
        record
    }

    async fn read_response(records: Vec<Vec<u8>>) -> std::io::Result<Option<Vec<u8>>> {
        let (mut client, mut peer) = tokio::io::duplex(BUFFER_SIZE_MAX_TLS_RECORD * 2);
        let writer = tokio::spawn(async move {
            for record in records {
                peer.write_all(&record).await?;
            }
            peer.shutdown().await
        });

        let tester =
            ProtocolTester::new(crate::utils::test_support::example_com_loopback_target(443));
        let response = tester.read_server_hello_response(&mut client).await;
        writer.await.expect("test writer should finish")?;
        Ok(response)
    }

    #[test]
    fn test_server_hello_payload_len_accepts_full_fragment() {
        let body_len = BUFFER_SIZE_MAX_TLS_RECORD - 4;
        let mut record = vec![0u8; 9];
        record[0] = CONTENT_TYPE_HANDSHAKE;
        record[5] = HANDSHAKE_TYPE_SERVER_HELLO;
        record[6] = ((body_len >> 16) & 0xff) as u8;
        record[7] = ((body_len >> 8) & 0xff) as u8;
        record[8] = (body_len & 0xff) as u8;

        assert_eq!(
            ProtocolTester::server_hello_payload_len(&record),
            Some(BUFFER_SIZE_MAX_TLS_RECORD)
        );

        record[6..9].copy_from_slice(&[u8::MAX; 3]);
        assert_eq!(
            ProtocolTester::server_hello_payload_len(&record),
            Some(0x0100_0003)
        );
    }

    #[test]
    fn probe_aggregate_prefers_support_over_rejection() {
        let mut aggregate = ProbeAggregate::default();
        aggregate.record(Some(false));
        aggregate.record(None);
        aggregate.record(Some(true));
        assert_eq!(aggregate.result(), Some(true));
    }

    #[test]
    fn probe_aggregate_preserves_unknown_over_rejection() {
        let mut aggregate = ProbeAggregate::default();
        aggregate.record(None);
        aggregate.record(Some(false));
        assert_eq!(aggregate.result(), None);
    }

    #[test]
    fn probe_aggregate_reports_unknown_when_no_signal() {
        let aggregate = ProbeAggregate::default();
        assert_eq!(aggregate.result(), None);
    }

    #[test]
    fn probe_aggregate_reports_rejection_without_unknowns() {
        let mut aggregate = ProbeAggregate::default();
        aggregate.record(Some(false));
        assert_eq!(aggregate.result(), Some(false));
    }

    #[tokio::test]
    async fn read_server_hello_response_handles_missing_and_non_server_hello_records() {
        assert_eq!(read_response(vec![]).await.unwrap(), None);

        let alert = tls_record(21, &[2, 40]);
        assert_eq!(
            read_response(vec![alert.clone()]).await.unwrap(),
            Some(alert)
        );
    }

    #[tokio::test]
    async fn read_server_hello_response_preserves_a_complete_server_hello_record() {
        let payload = [HANDSHAKE_TYPE_SERVER_HELLO, 0, 0, 0];
        let record = tls_record(CONTENT_TYPE_HANDSHAKE, &payload);

        assert_eq!(
            read_response(vec![record.clone()]).await.unwrap(),
            Some(record)
        );
    }

    #[tokio::test]
    async fn read_server_hello_response_reassembles_server_hello_fragments() {
        let payload = [HANDSHAKE_TYPE_SERVER_HELLO, 0, 0, 5, 1, 2, 3, 4, 5];
        let first = tls_record(CONTENT_TYPE_HANDSHAKE, &payload[..6]);
        let second = tls_record(CONTENT_TYPE_HANDSHAKE, &payload[6..]);

        assert_eq!(
            read_response(vec![first, second]).await.unwrap(),
            Some(tls_record(CONTENT_TYPE_HANDSHAKE, &payload))
        );
    }

    #[tokio::test]
    async fn read_server_hello_response_rejects_invalid_continuations_and_oversized_hello() {
        let partial = [HANDSHAKE_TYPE_SERVER_HELLO, 0, 0, 5, 1];
        let first = tls_record(CONTENT_TYPE_HANDSHAKE, &partial);
        assert_eq!(
            read_response(vec![first.clone(), tls_record(21, &[2, 40])])
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            read_response(vec![first, tls_record(CONTENT_TYPE_HANDSHAKE, &[2])])
                .await
                .unwrap(),
            None
        );

        let oversized_length = u32::try_from(BUFFER_SIZE_MAX_TLS_RECORD)
            .expect("record buffer limit should fit the handshake length")
            .to_be_bytes();
        let mut oversized_hello = vec![HANDSHAKE_TYPE_SERVER_HELLO];
        oversized_hello.extend_from_slice(&oversized_length[1..]);
        assert_eq!(
            read_response(vec![tls_record(CONTENT_TYPE_HANDSHAKE, &oversized_hello)])
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn read_server_hello_response_rejects_oversized_or_truncated_tls_records() {
        let record_len = u16::try_from(BUFFER_SIZE_MAX_TLS_RECORD + 1)
            .expect("oversized TLS record length should fit u16");
        let mut oversized_header = vec![CONTENT_TYPE_HANDSHAKE, 0x03, 0x01];
        oversized_header.extend_from_slice(&record_len.to_be_bytes());
        assert_eq!(read_response(vec![oversized_header]).await.unwrap(), None);

        let total_record_limit = crate::constants::BUFFER_SIZE_MAX_WITH_OVERHEAD;
        let record_len = u16::try_from(total_record_limit - TLS_RECORD_HEADER_SIZE + 1)
            .expect("record length beyond the bounded allocation limit should fit u16");
        let mut excessive_record_header = vec![CONTENT_TYPE_HANDSHAKE, 0x03, 0x01];
        excessive_record_header.extend_from_slice(&record_len.to_be_bytes());
        assert_eq!(
            read_response(vec![excessive_record_header]).await.unwrap(),
            None
        );

        let mut truncated_record = vec![CONTENT_TYPE_HANDSHAKE, 0x03, 0x01, 0, 5];
        truncated_record.push(HANDSHAKE_TYPE_SERVER_HELLO);
        assert_eq!(read_response(vec![truncated_record]).await.unwrap(), None);
    }

    #[test]
    fn server_hello_payload_length_rejects_non_server_hello_and_short_headers() {
        assert_eq!(ProtocolTester::server_hello_payload_len(&[]), None);

        let truncated_server_hello = [
            CONTENT_TYPE_HANDSHAKE,
            0x03,
            0x03,
            0,
            1,
            HANDSHAKE_TYPE_SERVER_HELLO,
        ];
        assert_eq!(
            ProtocolTester::server_hello_payload_len(&truncated_server_hello),
            None
        );

        let mut not_handshake = [0u8; 9];
        not_handshake[0] = 21;
        not_handshake[5] = HANDSHAKE_TYPE_SERVER_HELLO;
        assert_eq!(
            ProtocolTester::server_hello_payload_len(&not_handshake),
            None
        );

        let mut not_server_hello = [0u8; 9];
        not_server_hello[0] = CONTENT_TYPE_HANDSHAKE;
        assert_eq!(
            ProtocolTester::server_hello_payload_len(&not_server_hello),
            None
        );

        let truncated_length = [
            CONTENT_TYPE_HANDSHAKE,
            0,
            0,
            0,
            3,
            HANDSHAKE_TYPE_SERVER_HELLO,
            0,
            0,
        ];
        assert_eq!(
            ProtocolTester::server_hello_payload_len(&truncated_length),
            None
        );
    }

    #[tokio::test]
    async fn fetch_server_hello_addr_parses_local_server_hello() {
        let (addr, server) = local_server(valid_server_hello()).await;
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");
        let tester = ProtocolTester::new(target)
            .with_connect_timeout(std::time::Duration::from_secs(1))
            .with_read_timeout(std::time::Duration::from_secs(1));

        let result = tester
            .fetch_server_hello_addr(Protocol::TLS12, addr)
            .await
            .expect("local ServerHello should be processed");
        server.await.expect("mock server should finish");

        assert!(result.is_some());
    }

    /// Offered cipher suites of a single-record ClientHello with an empty
    /// session id.
    fn offered_ciphers(client_hello: &[u8]) -> Vec<u16> {
        let ciphers_len = usize::from(u16::from_be_bytes([client_hello[44], client_hello[45]]));
        client_hello[46..46 + ciphers_len]
            .chunks(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect()
    }

    #[tokio::test]
    async fn fetch_server_hello_addr_reaches_rc4_only_servers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Emulates rc4.badssl.com: a ServerHello only when RC4 is offered,
        // otherwise a handshake_failure alert.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local address should exist");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept should succeed");
            let mut client_hello = [0; 4096];
            let bytes_read = stream
                .read(&mut client_hello)
                .await
                .expect("ClientHello should be read");
            let response = if offered_ciphers(&client_hello[..bytes_read]).contains(&0x0005) {
                valid_server_hello()
            } else {
                tls_record(21, &[2, 40])
            };
            stream
                .write_all(&response)
                .await
                .expect("response should be sent");
        });
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");
        let tester = ProtocolTester::new(target)
            .with_connect_timeout(std::time::Duration::from_secs(1))
            .with_read_timeout(std::time::Duration::from_secs(1));

        let result = tester
            .fetch_server_hello_addr(Protocol::TLS12, addr)
            .await
            .expect("RC4-only ServerHello should be processed");
        server.await.expect("mock server should finish");

        assert!(result.is_some());
    }

    #[tokio::test]
    async fn fetch_server_hello_addr_treats_tls_alert_as_unknown() {
        let (addr, server) = local_server(tls_record(21, &[2, 40])).await;
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");
        let tester = ProtocolTester::new(target)
            .with_connect_timeout(std::time::Duration::from_secs(1))
            .with_read_timeout(std::time::Duration::from_secs(1));

        assert!(
            tester
                .fetch_server_hello_addr(Protocol::TLS12, addr)
                .await
                .expect("a TLS alert should leave feature detection inconclusive")
                .is_none()
        );
        server.await.expect("mock server should finish");
    }

    #[tokio::test]
    async fn heartbeat_extension_detection_reports_server_support() {
        let mut response = valid_server_hello();
        let heartbeat_extension = response.len() - 5;
        response[heartbeat_extension..].copy_from_slice(&[0, 0x0f, 0, 1, 1]);
        let (addr, server) = local_server(response).await;
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");
        let tester = ProtocolTester::new(target)
            .with_connect_timeout(std::time::Duration::from_secs(1))
            .with_read_timeout(std::time::Duration::from_secs(1));

        assert_eq!(
            tester
                .detect_heartbeat_extension(Protocol::TLS12)
                .await
                .expect("a valid heartbeat response should be processed"),
            Some(true)
        );
        server.await.expect("mock server should finish");
    }

    #[tokio::test]
    async fn fetch_server_hello_addr_returns_unknown_when_server_stalls() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener
            .local_addr()
            .expect("test listener should have an address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept should succeed");
            let mut client_hello = [0; 4096];
            assert!(
                stream
                    .read(&mut client_hello)
                    .await
                    .expect("ClientHello should be read")
                    > 0
            );
            std::future::pending::<()>().await;
        });
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");
        let tester = ProtocolTester::new(target)
            .with_connect_timeout(std::time::Duration::from_secs(1))
            .with_read_timeout(std::time::Duration::from_millis(50));

        assert!(
            tester
                .fetch_server_hello_addr(Protocol::TLS12, addr)
                .await
                .expect("a stalled server should leave feature detection inconclusive")
                .is_none()
        );
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn session_resumption_is_unknown_after_connection_failure() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener
            .local_addr()
            .expect("test listener should have an address");
        drop(listener);
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");
        let tester =
            ProtocolTester::new(target).with_connect_timeout(std::time::Duration::from_millis(100));

        assert_eq!(
            tester.detect_session_resumption(Protocol::TLS12).await,
            (None, None)
        );
    }

    #[tokio::test]
    async fn session_resumption_all_ips_is_unknown_when_connections_fail() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener
            .local_addr()
            .expect("test listener should have an address");
        drop(listener);
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec!["127.0.0.2".parse().unwrap(), addr.ip()],
        )
        .expect("test target should be valid");
        let tester = ProtocolTester::new(target)
            .with_connect_timeout(std::time::Duration::from_millis(100))
            .with_test_all_ips(true);

        assert_eq!(
            tester.detect_session_resumption(Protocol::TLS12).await,
            (None, None)
        );
    }

    #[tokio::test]
    async fn session_resumption_all_ips_skips_targets_with_invalid_hostnames() {
        let target = crate::utils::network::Target {
            hostname: String::new(),
            port: 443,
            ip_addresses: vec!["127.0.0.1".parse().unwrap()],
        };
        let tester = ProtocolTester::new(target).with_test_all_ips(true);

        assert_eq!(
            tester.detect_session_resumption(Protocol::TLS12).await,
            (None, None)
        );
    }

    #[tokio::test]
    async fn all_ips_feature_detection_continues_after_connection_failure() {
        let (addr, server) = local_server(valid_server_hello()).await;
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec!["127.0.0.2".parse().unwrap(), addr.ip()],
        )
        .expect("test target should be valid");
        let tester = ProtocolTester::new(target)
            .with_connect_timeout(std::time::Duration::from_secs(1))
            .with_read_timeout(std::time::Duration::from_secs(1))
            .with_test_all_ips(true);

        assert_eq!(
            tester
                .detect_secure_renegotiation(Protocol::TLS12)
                .await
                .expect("connection failure at one address should not stop probing"),
            Some(true)
        );
        server.await.expect("mock server should finish");
    }

    #[tokio::test]
    async fn all_ips_feature_detection_propagates_client_hello_build_failure() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener
            .local_addr()
            .expect("test listener should have an address");
        let server = tokio::spawn(async move {
            let _ = listener
                .accept()
                .await
                .expect("feature probe should connect before building its ClientHello");
        });
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");
        let tester = ProtocolTester::new(target)
            .with_connect_timeout(std::time::Duration::from_secs(1))
            .with_test_all_ips(true)
            .with_sni(Some("x".repeat(usize::from(u16::MAX) + 1)));

        assert!(
            tester.fetch_server_hello(Protocol::TLS12).await.is_err(),
            "an invalid ClientHello must propagate through the all-IP path"
        );
        server.await.expect("local server should finish");
    }

    #[tokio::test]
    async fn all_ips_feature_detection_returns_unknown_when_every_connection_fails() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let port = listener
            .local_addr()
            .expect("test listener should have an address")
            .port();
        drop(listener);

        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.2".parse().unwrap(), "127.0.0.3".parse().unwrap()],
        )
        .expect("test target should be valid");
        let tester = ProtocolTester::new(target)
            .with_connect_timeout(std::time::Duration::from_millis(100))
            .with_test_all_ips(true);

        assert_eq!(
            tester
                .detect_secure_renegotiation(Protocol::TLS12)
                .await
                .expect("all failed addresses should leave the feature unknown"),
            None
        );
    }

    #[tokio::test]
    async fn feature_detection_rejects_targets_without_socket_addresses() {
        let target = crate::utils::network::Target {
            hostname: "example.com".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        };
        let tester = ProtocolTester::new(target);

        assert!(matches!(
            tester.fetch_server_hello(Protocol::TLS12).await,
            Err(crate::TlsError::NoSocketAddresses)
        ));
        assert!(matches!(
            tester.detect_heartbeat_extension(Protocol::TLS12).await,
            Err(crate::TlsError::NoSocketAddresses)
        ));
        assert!(matches!(
            tester.detect_secure_renegotiation(Protocol::TLS12).await,
            Err(crate::TlsError::NoSocketAddresses)
        ));
    }

    #[tokio::test]
    async fn feature_detection_is_inconclusive_when_rdp_preamble_fails() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener
            .local_addr()
            .expect("test listener should have an address");
        let server = tokio::spawn(async move {
            let _ = listener.accept().await.expect("test server should accept");
        });
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");
        let tester = ProtocolTester::new(target)
            .with_rdp(true)
            .with_connect_timeout(std::time::Duration::from_secs(1))
            .with_read_timeout(std::time::Duration::from_secs(1));

        assert!(
            tester
                .fetch_server_hello_addr(Protocol::TLS12, addr)
                .await
                .expect("RDP negotiation failure should not abort feature detection")
                .is_none()
        );
        server.await.expect("mock server should finish");
    }

    #[tokio::test]
    async fn feature_detection_is_inconclusive_when_starttls_negotiation_fails() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener
            .local_addr()
            .expect("test listener should have an address");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("test server should accept");
            socket
                .write_all(b"invalid SMTP greeting\r\n")
                .await
                .expect("test server should send its greeting");
        });
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");
        let tester = ProtocolTester::new(target)
            .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP))
            .with_connect_timeout(std::time::Duration::from_secs(1))
            .with_read_timeout(std::time::Duration::from_secs(1));

        assert!(
            tester
                .fetch_server_hello_addr(Protocol::TLS12, addr)
                .await
                .expect("STARTTLS negotiation failure should not abort feature detection")
                .is_none()
        );
        server.await.expect("mock server should finish");
    }

    #[tokio::test]
    async fn feature_detection_continues_after_successful_starttls_negotiation() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener
            .local_addr()
            .expect("test listener should have an address");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("test server should accept");
            socket
                .write_all(b"220 localhost ready\r\n")
                .await
                .expect("server should send SMTP greeting");

            let mut command = Vec::new();
            loop {
                let mut byte = [0];
                socket
                    .read_exact(&mut byte)
                    .await
                    .expect("server should read EHLO");
                command.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            assert_eq!(command, b"EHLO localhost\r\n");
            socket
                .write_all(b"250-localhost\r\n250-STARTTLS\r\n250 OK\r\n")
                .await
                .expect("server should advertise STARTTLS");

            command.clear();
            loop {
                let mut byte = [0];
                socket
                    .read_exact(&mut byte)
                    .await
                    .expect("server should read STARTTLS");
                command.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            assert_eq!(command, b"STARTTLS\r\n");
            socket
                .write_all(b"220 begin TLS\r\n")
                .await
                .expect("server should accept STARTTLS");

            let mut header = [0; TLS_RECORD_HEADER_SIZE];
            socket
                .read_exact(&mut header)
                .await
                .expect("server should receive ClientHello header");
            let mut client_hello = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
            socket
                .read_exact(&mut client_hello)
                .await
                .expect("server should receive ClientHello body");
            socket
                .write_all(&tls_record(21, &[2, 40]))
                .await
                .expect("server should send a TLS alert");
        });
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");
        let tester = ProtocolTester::new(target)
            .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP))
            .with_connect_timeout(std::time::Duration::from_secs(1))
            .with_read_timeout(std::time::Duration::from_secs(1));

        assert!(
            tester
                .fetch_server_hello_addr(Protocol::TLS12, addr)
                .await
                .expect("TLS alert after successful STARTTLS should remain inconclusive")
                .is_none()
        );
        server.await.expect("local SMTP fixture should finish");
    }

    #[tokio::test]
    async fn fetch_server_hello_addr_treats_alert_and_connect_errors_as_unknown() {
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(std::io::sink)
            .finish();
        let _default_subscriber = tracing::subscriber::set_default(subscriber);

        let (alert_addr, alert_server) = local_server(tls_record(21, &[2, 40])).await;
        let alert_target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            alert_addr.port(),
            vec![alert_addr.ip()],
        )
        .expect("test target should be valid");
        let alert_tester = ProtocolTester::new(alert_target)
            .with_connect_timeout(std::time::Duration::from_secs(1))
            .with_read_timeout(std::time::Duration::from_secs(1));
        let alert_result = alert_tester
            .fetch_server_hello_addr(Protocol::TLS12, alert_addr)
            .await
            .expect("alert parse failure should not abort feature detection");
        alert_server.await.expect("mock server should finish");
        assert!(alert_result.is_none());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local address should exist");
        drop(listener);
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");
        let tester =
            ProtocolTester::new(target).with_connect_timeout(std::time::Duration::from_millis(100));

        assert!(
            tester
                .fetch_server_hello_addr(Protocol::TLS12, addr)
                .await
                .expect("connect failure should be inconclusive")
                .is_none()
        );
    }

    #[tokio::test]
    async fn feature_detection_wrappers_return_unknown_on_connection_failure() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener
            .local_addr()
            .expect("test listener should have an address");
        drop(listener);
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");
        let tester =
            ProtocolTester::new(target).with_connect_timeout(std::time::Duration::from_millis(100));

        assert_eq!(
            tester
                .detect_heartbeat_extension(Protocol::TLS12)
                .await
                .expect("connection failure should leave heartbeat unknown"),
            None
        );
        assert_eq!(
            tester
                .detect_secure_renegotiation(Protocol::TLS12)
                .await
                .expect("connection failure should leave renegotiation unknown"),
            None
        );
    }
}
