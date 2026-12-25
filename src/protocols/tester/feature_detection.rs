use super::ProtocolTester;
use crate::Result;
use crate::constants::{
    BUFFER_SIZE_MAX_TLS_RECORD, CONTENT_TYPE_HANDSHAKE, HANDSHAKE_TYPE_SERVER_HELLO,
    TLS_RECORD_HEADER_SIZE,
};
use crate::protocols::{
    Extension, Protocol,
    handshake::{ClientHelloBuilder, ServerHello, ServerHelloParser},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

/// TLS heartbeat extension (RFC 6520) and its `peer_allowed_to_send` mode.
const EXTENSION_HEARTBEAT: u16 = 0x000f;
const HEARTBEAT_PEER_ALLOWED_TO_SEND: u8 = 0x01;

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
        // Each protocol row probes resumption over that protocol only, so a
        // TLS 1.3 ticket never answers for TLS 1.2. The resumption tester's
        // single-shot probe reports (session-id caching, session tickets) and
        // yields honest `None`s on connection failure instead of a false
        // negative.
        self.session_resumption_tester().quick_probe(protocol).await
    }

    fn session_resumption_tester(
        &self,
    ) -> crate::protocols::session_resumption::SessionResumptionTester {
        crate::protocols::session_resumption::SessionResumptionTester::new(self.target.clone())
            .with_connect_timeout(self.connect_timeout)
            .with_retry_config(self.retry_config.clone())
            .with_sni(self.sni_hostname.clone())
            .with_starttls(
                self.starttls_protocol,
                Some(self.starttls_negotiation_hostname()),
            )
            .with_starttls_server_mode(self.starttls_server_mode)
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
        let addr = crate::utils::target_addrs::first_socket_addr(&self.target)?;
        self.fetch_server_hello_addr(protocol, addr).await
    }

    /// The ServerHello answering the feature probe, `None` when the probe
    /// got no readable answer. A probe the server resets is sent again while
    /// the backend throttles this client (a connection-rate limiter resets
    /// hellos it would otherwise answer, see `crate::utils::backend_pacer`);
    /// a reset it keeps leaves the feature unknown.
    async fn fetch_server_hello_addr(
        &self,
        protocol: Protocol,
        addr: std::net::SocketAddr,
    ) -> Result<Option<ServerHello>> {
        let outcome = crate::utils::backend_pacer::retry_resets(addr, hello_run, || {
            self.fetch_server_hello_once(protocol, addr)
        })
        .await;
        match outcome {
            Err(error) if crate::utils::backend_pacer::is_connection_reset(&error) => Ok(None),
            outcome => outcome,
        }
    }

    async fn fetch_server_hello_once(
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

        if let Some(starttls_proto) = self.starttls_protocol {
            let negotiator = crate::starttls::protocols::get_negotiator(
                starttls_proto,
                self.starttls_negotiation_hostname(),
                self.starttls_server_mode,
            );
            if crate::starttls::protocols::negotiate_starttls_paced(
                addr,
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
        // RFC 6520 §2: a server echoes the heartbeat extension only when the
        // ClientHello offered it, so without the offer a heartbeat-enabled
        // server (Heartbleed-era OpenSSL) always read as "No".
        builder.add_extension(Extension::new(
            EXTENSION_HEARTBEAT,
            vec![HEARTBEAT_PEER_ALLOWED_TO_SEND],
        ));
        let sni_hostname = crate::utils::network::sni_hostname_for_target(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );
        let client_hello = builder.build_with_defaults(sni_hostname.as_deref())?;

        let response = match timeout(self.read_timeout, async {
            stream.write_all(&client_hello).await?;
            self.read_server_hello_response(&mut stream).await
        })
        .await
        {
            Ok(Ok(Some(resp))) => resp,
            Ok(Err(source)) if crate::utils::backend_pacer::is_reset_kind(source.kind()) => {
                return Err(crate::TlsError::IoError { source });
            }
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

    /// The response to the feature probe: `Ok(None)` when it is not
    /// readable, an error when the server reset the connection.
    async fn read_server_hello_response<S>(
        &self,
        stream: &mut S,
    ) -> std::io::Result<Option<Vec<u8>>>
    where
        S: AsyncRead + Unpin,
    {
        let Some(mut first_record) = Self::read_tls_record(stream).await? else {
            return Ok(None);
        };
        // A warning alert (unrecognized_name for the SNI) may precede the
        // ServerHello; it does not end the handshake.
        while crate::protocols::tls_record::leading_warning_alert_len(&first_record)
            == Some(first_record.len())
        {
            let Some(record) = Self::read_tls_record(stream).await? else {
                return Ok(None);
            };
            first_record = record;
        }

        let Some(server_hello_payload_len) = Self::server_hello_payload_len(&first_record) else {
            return Ok(Some(first_record));
        };

        let first_payload = &first_record[5..];
        if first_payload.len() >= server_hello_payload_len {
            return Ok(Some(first_record));
        }
        if server_hello_payload_len > BUFFER_SIZE_MAX_TLS_RECORD {
            return Ok(None);
        }

        let mut handshake = first_payload.to_vec();
        while handshake.len() < server_hello_payload_len {
            let Some(record) = Self::read_tls_record(stream).await? else {
                return Ok(None);
            };
            if record.first() != Some(&CONTENT_TYPE_HANDSHAKE) {
                return Ok(None);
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
        Ok(Some(response))
    }

    /// One TLS record: `Ok(None)` on a close or an unreadable record, an
    /// error when the server reset the connection.
    async fn read_tls_record<S>(stream: &mut S) -> std::io::Result<Option<Vec<u8>>>
    where
        S: AsyncRead + Unpin,
    {
        let mut header = [0u8; 5];
        if let Err(error) = stream.read_exact(&mut header).await {
            return super::probing::reset_or_closed(error);
        }

        let Some(total_len) = crate::protocols::tls_record::total_len(&header) else {
            return Ok(None);
        };

        let mut record = vec![0u8; total_len];
        record[..TLS_RECORD_HEADER_SIZE].copy_from_slice(&header);
        if let Err(error) = stream
            .read_exact(&mut record[TLS_RECORD_HEADER_SIZE..])
            .await
        {
            return super::probing::reset_or_closed(error);
        }
        Ok(Some(record))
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

/// How one feature probe ended, for `backend_pacer::retry_resets`: a
/// ServerHello answers it, a reset is the limiter's or the server's, and
/// anything else (no readable answer, a STARTTLS refusal) shows nothing.
fn hello_run(outcome: &Result<Option<ServerHello>>) -> crate::utils::backend_pacer::ProbeRun {
    use crate::utils::backend_pacer::ProbeRun;
    match outcome {
        Ok(Some(_)) => ProbeRun::Answered,
        Err(error) if crate::utils::backend_pacer::is_connection_reset(error) => ProbeRun::Reset,
        Ok(None) | Err(_) => ProbeRun::Failed,
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn valid_server_hello() -> Vec<u8> {
        let mut payload = vec![HANDSHAKE_TYPE_SERVER_HELLO, 0, 0, 45, 0x03, 0x03];
        payload.extend_from_slice(&[0; 32]);
        payload.extend_from_slice(&[0, 0x13, 0x01, 0, 0, 5, 0xff, 0x01, 0, 1, 0]);
        tls_record(CONTENT_TYPE_HANDSHAKE, &payload)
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
        response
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
    async fn read_server_hello_response_skips_a_warning_alert_before_the_server_hello() {
        // Regression: a warning unrecognized_name alert ahead of the
        // ServerHello (`openssl s_server -servername other`) was returned as
        // the response, so heartbeat and secure renegotiation read unknown.
        let payload = [HANDSHAKE_TYPE_SERVER_HELLO, 0, 0, 0];
        let record = tls_record(CONTENT_TYPE_HANDSHAKE, &payload);
        let warning = tls_record(21, &[1, 112]);
        assert_eq!(
            read_response(vec![warning.clone(), record.clone()])
                .await
                .unwrap(),
            Some(record)
        );
        assert_eq!(read_response(vec![warning]).await.unwrap(), None);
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

    fn loopback_tester(addr: SocketAddr) -> ProtocolTester {
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");
        ProtocolTester::new(target)
            .with_connect_timeout(std::time::Duration::from_secs(1))
            .with_read_timeout(std::time::Duration::from_secs(1))
    }

    /// Regression: a connection-rate limiter that reset the heartbeat /
    /// secure renegotiation probe left the feature unknown (`null`) although
    /// the scan paced every other probe and sent it again; a serial run
    /// answered it. The reset probe is now sent again while the backend
    /// throttles, and a reset it keeps still reads unknown.
    #[tokio::test]
    async fn fetch_server_hello_addr_sends_a_reset_probe_again() {
        let (upstream, server) = local_server(valid_server_hello()).await;
        let proxy = crate::utils::test_support::spawn_reset_proxy(upstream, &[0]).await;
        let _pacer = crate::utils::test_support::fast_backend_pacer(proxy);
        let hello = loopback_tester(proxy)
            .fetch_server_hello_addr(Protocol::TLS12, proxy)
            .await
            .expect("the probe sent again should be answered");
        server.await.expect("mock server should finish");
        assert!(hello.is_some());

        let (upstream, _server) = local_server(valid_server_hello()).await;
        let proxy = crate::utils::test_support::spawn_reset_proxy(upstream, &[0]).await;
        assert!(
            loopback_tester(proxy)
                .fetch_server_hello_addr(Protocol::TLS12, proxy)
                .await
                .expect("a kept reset leaves the feature unknown")
                .is_none()
        );
    }

    #[test]
    fn hello_runs_tell_answers_resets_and_failures_apart() {
        use crate::utils::backend_pacer::ProbeRun;
        let hello = ServerHelloParser::parse(&valid_server_hello()).expect("valid ServerHello");
        assert_eq!(hello_run(&Ok(Some(hello))), ProbeRun::Answered);
        assert_eq!(hello_run(&Ok(None)), ProbeRun::Failed);
        assert_eq!(
            hello_run(&Err(crate::TlsError::IoError {
                source: std::io::Error::from(std::io::ErrorKind::ConnectionReset),
            })),
            ProbeRun::Reset
        );
        assert_eq!(
            hello_run(&Err(crate::TlsError::Other("x".into()))),
            ProbeRun::Failed
        );
    }

    #[tokio::test]
    async fn read_server_hello_response_returns_a_reset() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local address should exist");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept should succeed");
            stream.set_zero_linger().expect("linger should be set");
        });
        let mut client = tokio::net::TcpStream::connect(addr)
            .await
            .expect("client should connect");
        server.await.expect("server should finish");
        let tester = loopback_tester(addr);
        let error = tester
            .read_server_hello_response(&mut client)
            .await
            .expect_err("a reset is returned as an error");
        assert!(crate::utils::backend_pacer::is_reset_kind(error.kind()));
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
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Like OpenSSL 1.0.1 (RFC 6520 §2), the server echoes the heartbeat
        // extension only when the ClientHello offered it.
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
            let offered = client_hello[..bytes_read]
                .windows(5)
                .any(|window| window == [0, 0x0f, 0, 1, 1]);
            let mut response = valid_server_hello();
            if offered {
                let heartbeat_extension = response.len() - 5;
                response[heartbeat_extension..].copy_from_slice(&[0, 0x0f, 0, 1, 1]);
            }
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
    async fn session_resumption_is_unknown_when_the_connection_fails() {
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
        let tester =
            ProtocolTester::new(target).with_connect_timeout(std::time::Duration::from_millis(100));

        assert_eq!(
            tester.detect_session_resumption(Protocol::TLS12).await,
            (None, None)
        );
    }

    #[tokio::test]
    async fn session_resumption_with_an_invalid_hostname_is_unknown() {
        let target = crate::utils::network::Target {
            hostname: String::new(),
            port: 443,
            ip_addresses: vec!["127.0.0.1".parse().unwrap()],
        };
        let tester = ProtocolTester::new(target);

        assert_eq!(
            tester.detect_session_resumption(Protocol::TLS12).await,
            (None, None)
        );
    }

    #[tokio::test]
    async fn feature_detection_reads_secure_renegotiation_from_the_server_hello() {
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

        assert_eq!(
            tester
                .detect_secure_renegotiation(Protocol::TLS12)
                .await
                .expect("a ServerHello should be read"),
            Some(true)
        );
        server.await.expect("mock server should finish");
    }

    #[tokio::test]
    async fn feature_detection_propagates_client_hello_build_failure() {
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
            .with_sni(Some("x".repeat(usize::from(u16::MAX) + 1)));

        assert!(
            tester.fetch_server_hello(Protocol::TLS12).await.is_err(),
            "an invalid ClientHello must propagate"
        );
        server.await.expect("local server should finish");
    }

    #[tokio::test]
    async fn feature_detection_returns_unknown_when_the_connection_fails() {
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
        let tester =
            ProtocolTester::new(target).with_connect_timeout(std::time::Duration::from_millis(100));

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
            .with_starttls(Some(crate::starttls::StarttlsProtocol::RDP))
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
        let _default_subscriber = crate::test_tracing::set_subscriber(subscriber);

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
