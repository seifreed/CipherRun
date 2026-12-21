use super::{CIPHER_SUITE_BASE_OFFSET, SERVER_HELLO_MIN_SIZE, SESSION_ID_LENGTH_OFFSET};
use super::{
    CONTENT_TYPE_HANDSHAKE, CipherTester, HANDSHAKE_TYPE_SERVER_HELLO, Result, TlsConnectionPool,
    timeout,
};
use crate::ciphers::CipherSuite;
use crate::protocols::{Protocol, handshake::ClientHelloBuilder};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;

impl CipherTester {
    pub(super) async fn test_cipher_handshake_only(
        &self,
        cipher: &CipherSuite,
        protocol: Protocol,
        pool: Option<&Arc<TlsConnectionPool>>,
    ) -> Result<(bool, Option<u64>)> {
        let hexcode = match u16::from_str_radix(&cipher.hexcode, 16) {
            Ok(h) => h,
            Err(error) => {
                return Err(crate::TlsError::ParseError {
                    message: format!("Invalid cipher hexcode '{}': {}", cipher.hexcode, error),
                });
            }
        };

        let start = std::time::Instant::now();
        let supported = if let Some(pool) = pool {
            self.try_cipher_handshake_with_pool(protocol, hexcode, pool)
                .await?
        } else {
            self.try_cipher_handshake(protocol, hexcode).await?
        };

        let handshake_time_ms = if supported {
            Some(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX))
        } else {
            None
        };

        Ok((supported, handshake_time_ms))
    }

    pub(super) async fn determine_server_preference(
        &self,
        protocol: Protocol,
        supported_ciphers: &[CipherSuite],
    ) -> Result<Vec<String>> {
        if supported_ciphers.is_empty() {
            return Ok(Vec::new());
        }

        let cipher_hexcodes: Vec<u16> = supported_ciphers
            .iter()
            .map(|cipher| {
                u16::from_str_radix(&cipher.hexcode, 16).map_err(|error| {
                    crate::TlsError::ParseError {
                        message: format!("Invalid cipher hexcode '{}': {}", cipher.hexcode, error),
                    }
                })
            })
            .collect::<Result<_>>()?;

        if cipher_hexcodes.len() < 2 {
            return Ok(Vec::new());
        }

        let (first_choice, second_choice, third_choice, reversed, rotated) = self
            .run_preference_tests(protocol, &cipher_hexcodes)
            .await?;

        let analyzer = super::CipherPreferenceAnalyzer::new(
            first_choice,
            second_choice,
            third_choice,
            cipher_hexcodes.clone(),
            reversed,
            rotated,
        );

        if !analyzer.is_server_preference() {
            return Ok(Vec::new());
        }

        match first_choice {
            Some(first) => Ok(self
                .eliminate_preference_order(protocol, first, &cipher_hexcodes)
                .await),
            None => Ok(analyzer.build_preference_order(supported_ciphers)),
        }
    }

    /// Recover the server's full preference order by iterative elimination:
    /// remove the server's last choice from the offered set and ask again,
    /// as sslscan and testssl.sh do. Probing only three orderings fixes the
    /// first position but leaves the rest in client order, which `-P` would
    /// otherwise present as the server's ranking. If a probe fails or the
    /// server answers with a suite that was not offered, the unresolved
    /// suites are appended in client order.
    async fn eliminate_preference_order(
        &self,
        protocol: Protocol,
        first_choice: u16,
        cipher_hexcodes: &[u16],
    ) -> Vec<String> {
        let mut order = vec![first_choice];
        let mut remaining: Vec<u16> = cipher_hexcodes
            .iter()
            .copied()
            .filter(|&cipher| cipher != first_choice)
            .collect();

        while remaining.len() > 1 {
            match self.get_server_chosen_cipher(protocol, &remaining).await {
                Ok(Some(choice)) if remaining.contains(&choice) => {
                    order.push(choice);
                    remaining.retain(|&cipher| cipher != choice);
                }
                outcome => {
                    #[rustfmt::skip]
                    tracing::debug!(event_name = "cipher.preference_order.incomplete", protocol = protocol.name(), resolved_count = order.len(), unresolved_count = remaining.len(), error_type = if outcome.is_err() { "probe_failed" } else { "unexpected_choice" }, outcome = "partial", "Server cipher preference order only partially resolved");
                    break;
                }
            }
        }

        order.extend(remaining);
        order
            .into_iter()
            .map(|cipher| format!("{:04x}", cipher))
            .collect()
    }

    async fn run_preference_tests(
        &self,
        protocol: Protocol,
        cipher_hexcodes: &[u16],
    ) -> Result<(
        Option<u16>,
        Option<u16>,
        Option<u16>,
        Vec<u16>,
        Option<Vec<u16>>,
    )> {
        let first_choice = self
            .get_server_chosen_cipher(protocol, cipher_hexcodes)
            .await?;
        #[rustfmt::skip]
        tracing::debug!(event_name = "cipher.preference_probe.completed", protocol = protocol.name(), order = "original", offered_cipher_count = cipher_hexcodes.len(), server_choice = first_choice, outcome = if first_choice.is_some() { "selected" } else { "no_selection" }, "Cipher preference probe completed");

        let mut reversed = cipher_hexcodes.to_vec();
        reversed.reverse();
        let second_choice = self.get_server_chosen_cipher(protocol, &reversed).await?;
        #[rustfmt::skip]
        tracing::debug!(event_name = "cipher.preference_probe.completed", protocol = protocol.name(), order = "reversed", offered_cipher_count = reversed.len(), server_choice = second_choice, outcome = if second_choice.is_some() { "selected" } else { "no_selection" }, "Cipher preference probe completed");

        let (third_choice, rotated) = if cipher_hexcodes.len() >= 3 {
            let mut rotated = cipher_hexcodes.to_vec();
            rotated.rotate_right(1);
            let choice = self.get_server_chosen_cipher(protocol, &rotated).await?;
            #[rustfmt::skip]
            tracing::debug!(event_name = "cipher.preference_probe.completed", protocol = protocol.name(), order = "rotated", offered_cipher_count = rotated.len(), server_choice = choice, outcome = if choice.is_some() { "selected" } else { "no_selection" }, "Cipher preference probe completed");
            (choice, Some(rotated))
        } else {
            (None, None)
        };

        Ok((first_choice, second_choice, third_choice, reversed, rotated))
    }

    pub(super) async fn get_server_chosen_cipher(
        &self,
        protocol: Protocol,
        cipher_hexcodes: &[u16],
    ) -> Result<Option<u16>> {
        if self.test_all_ips {
            let addrs = self.target.socket_addrs();
            if addrs.is_empty() {
                return Err(crate::TlsError::NoSocketAddresses);
            }

            let mut last_error = None;
            for addr in addrs {
                match self
                    .get_server_chosen_cipher_addr(protocol, cipher_hexcodes, addr)
                    .await
                {
                    Ok(Some(cipher)) => return Ok(Some(cipher)),
                    Ok(None) => {}
                    Err(error) => last_error = Some(error),
                }
            }

            if let Some(error) = last_error {
                return Err(error);
            }
            return Ok(None);
        }

        let addr = self
            .target
            .socket_addrs()
            .first()
            .copied()
            .ok_or(crate::TlsError::NoSocketAddresses)?;
        self.get_server_chosen_cipher_addr(protocol, cipher_hexcodes, addr)
            .await
    }

    async fn get_server_chosen_cipher_addr(
        &self,
        protocol: Protocol,
        cipher_hexcodes: &[u16],
        addr: std::net::SocketAddr,
    ) -> Result<Option<u16>> {
        let mut stream = crate::utils::network::connect_with_timeout(
            addr,
            self.connect_timeout,
            self.retry_config.as_ref(),
        )
        .await?;

        if let Some(starttls_proto) = self.starttls_protocol {
            let negotiator = crate::starttls::protocols::get_negotiator(
                starttls_proto,
                self.starttls_negotiation_hostname(),
                self.starttls_server_mode,
            );
            crate::starttls::protocols::negotiate_starttls_with_timeout(
                negotiator.as_ref(),
                &mut stream,
                self.read_timeout,
            )
            .await?;
        }

        let mut builder = ClientHelloBuilder::new(protocol);
        builder.add_ciphers(cipher_hexcodes);
        let sni_hostname = crate::utils::network::sni_hostname_for_target(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );
        let client_hello = builder.build_with_defaults(sni_hostname.as_deref())?;

        match timeout(self.read_timeout, async {
            stream.write_all(&client_hello).await?;
            let response = Self::read_cipher_probe_response(&mut stream).await?;
            Self::parse_server_hello_cipher(&response, response.len())
        })
        .await
        {
            Ok(result) => result,
            Err(_) => Err(crate::TlsError::Timeout {
                duration: Some(self.read_timeout),
            }),
        }
    }

    /// Parse the server-chosen cipher suite from a ServerHello response.
    ///
    /// Returns `None` if the response is not a valid ServerHello or lacks
    /// enough bytes to extract the cipher suite.
    pub(super) fn parse_server_hello_cipher(
        response: &[u8],
        bytes_read: usize,
    ) -> Result<Option<u16>> {
        if bytes_read < SERVER_HELLO_MIN_SIZE {
            return Ok(None);
        }
        let received = response
            .get(..bytes_read)
            .ok_or_else(|| crate::TlsError::ParseError {
                message: "ServerHello read length exceeds response buffer".to_string(),
            })?;
        if received.first() != Some(&CONTENT_TYPE_HANDSHAKE)
            || received.get(5) != Some(&HANDSHAKE_TYPE_SERVER_HELLO)
        {
            return Err(crate::TlsError::ParseError {
                message: "Invalid ServerHello response".to_string(),
            });
        }

        // SERVER_HELLO_MIN_SIZE guarantees the session ID length byte exists.
        let session_id_len = received[SESSION_ID_LENGTH_OFFSET] as usize;
        if session_id_len > 32 {
            return Err(crate::TlsError::ParseError {
                message: format!("Invalid ServerHello session_id_len: {}", session_id_len),
            });
        }

        let cipher_offset = CIPHER_SUITE_BASE_OFFSET + session_id_len;
        let cipher_bytes = received
            .get(cipher_offset..cipher_offset + 2)
            .and_then(|bytes| <[u8; 2]>::try_from(bytes).ok())
            .ok_or_else(|| crate::TlsError::ParseError {
                message: "ServerHello truncated before cipher_suite".to_string(),
            })?;
        let cipher = u16::from_be_bytes(cipher_bytes);
        #[rustfmt::skip]
        tracing::debug!(event_name = "cipher.preference_probe.server_hello", session_id_len, cipher_offset, response_bytes = bytes_read, server_choice = cipher, outcome = "parsed", "ServerHello cipher choice parsed");
        Ok(Some(cipher))
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::test_support::example_com_loopback_target;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tracing::instrument::WithSubscriber;

    fn tester() -> CipherTester {
        CipherTester::new(example_com_loopback_target(443))
    }

    fn cipher(hexcode: &str) -> CipherSuite {
        CipherSuite {
            hexcode: hexcode.to_string(),
            openssl_name: "ECDHE-RSA-AES128-GCM-SHA256".to_string(),
            iana_name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string(),
            protocol: "TLSv1.2".to_string(),
            key_exchange: "ECDHE".to_string(),
            authentication: "RSA".to_string(),
            encryption: "AES128-GCM".to_string(),
            mac: "AEAD".to_string(),
            bits: 128,
            export: false,
        }
    }

    #[tokio::test]
    async fn preference_probe_skips_empty_and_single_cipher_lists() {
        assert!(
            tester()
                .determine_server_preference(Protocol::TLS12, &[])
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            tester()
                .determine_server_preference(Protocol::TLS12, &[cipher("c02f")])
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn preference_probe_rejects_invalid_cipher_hexcode_before_network_access() {
        let err = tester()
            .determine_server_preference(Protocol::TLS12, &[cipher("not-hex")])
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Invalid cipher hexcode"));
    }

    #[tokio::test]
    async fn preference_probe_classifies_a_stable_server_cipher_choice() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut stream, _) =
                    tokio::time::timeout(std::time::Duration::from_secs(2), listener.accept())
                        .await
                        .expect("probe should open each connection")
                        .unwrap();
                let mut client_hello = [0; 4096];
                let bytes_read = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    stream.read(&mut client_hello),
                )
                .await
                .expect("probe should send a ClientHello")
                .unwrap();
                assert!(bytes_read > 0);

                let mut response = vec![0; CIPHER_SUITE_BASE_OFFSET + 2];
                response[0] = CONTENT_TYPE_HANDSHAKE;
                let record_length = (response.len() - 5) as u16;
                response[3..5].copy_from_slice(&record_length.to_be_bytes());
                response[5] = HANDSHAKE_TYPE_SERVER_HELLO;
                response[CIPHER_SUITE_BASE_OFFSET..].copy_from_slice(&0xc02f_u16.to_be_bytes());
                stream.write_all(&response).await.unwrap();
            }
        });
        let target = crate::utils::network::Target::with_ips(
            "example.test".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .unwrap();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(std::io::sink)
            .finish();

        let order = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            CipherTester::new(target)
                .determine_server_preference(
                    Protocol::TLS12,
                    &[cipher("c02f"), cipher("c030"), cipher("c031")],
                )
                .with_subscriber(crate::test_tracing::dispatch(subscriber)),
        )
        .await
        .expect("preference probes should finish")
        .unwrap();

        server.await.unwrap();
        assert_eq!(order, ["c02f", "c030", "c031"]);
    }

    #[tokio::test]
    async fn preference_probe_ranks_probe_choices_when_the_first_probe_selects_nothing() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for connection in 0..3 {
                let (mut stream, _) =
                    tokio::time::timeout(std::time::Duration::from_secs(2), listener.accept())
                        .await
                        .expect("probe should open each connection")
                        .unwrap();
                let mut client_hello = [0; 4096];
                assert!(stream.read(&mut client_hello).await.unwrap() > 0);
                if connection == 0 {
                    // Too short to be a ServerHello: the original-order probe
                    // yields no selection.
                    stream
                        .write_all(&[0x16, 0x03, 0x03, 0, 1, 0])
                        .await
                        .unwrap();
                    continue;
                }
                let mut response = vec![0; CIPHER_SUITE_BASE_OFFSET + 2];
                response[0] = CONTENT_TYPE_HANDSHAKE;
                let record_length = (response.len() - 5) as u16;
                response[3..5].copy_from_slice(&record_length.to_be_bytes());
                response[5] = HANDSHAKE_TYPE_SERVER_HELLO;
                response[CIPHER_SUITE_BASE_OFFSET..].copy_from_slice(&0xc030_u16.to_be_bytes());
                stream.write_all(&response).await.unwrap();
            }
        });
        let target = crate::utils::network::Target::with_ips(
            "example.test".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .unwrap();

        // The reversed and rotated probes both pick c030 from different
        // positions, which proves server preference even though the first
        // probe could not be read, so the order is built from probe results.
        let order = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            CipherTester::new(target).determine_server_preference(
                Protocol::TLS12,
                &[cipher("c02f"), cipher("c030"), cipher("c031")],
            ),
        )
        .await
        .expect("preference probes should finish")
        .unwrap();

        server.await.unwrap();
        assert_eq!(order, ["c030", "c02f", "c031"]);
    }

    #[tokio::test]
    async fn preference_probe_propagates_starttls_negotiation_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream
                .write_all(b"500 STARTTLS unavailable\r\n")
                .await
                .unwrap();
        });
        let target = crate::utils::network::Target::with_ips(
            "example.test".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .unwrap();
        let tester =
            CipherTester::new(target).with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP));

        let error = tester
            .get_server_chosen_cipher(Protocol::TLS12, &[0xc02f, 0xc030])
            .await
            .expect_err("rejected SMTP greeting should fail preference negotiation");

        assert!(matches!(error, crate::TlsError::UnexpectedResponse { .. }));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn preference_probe_reports_a_server_hello_read_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut client_hello = [0; 4096];
            assert!(stream.read(&mut client_hello).await.unwrap() > 0);
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        });
        let target = crate::utils::network::Target::with_ips(
            "example.test".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .unwrap();
        let tester =
            CipherTester::new(target).with_read_timeout(std::time::Duration::from_millis(10));

        let error = tester
            .get_server_chosen_cipher(Protocol::TLS12, &[0xc02f, 0xc030])
            .await
            .expect_err("a peer that withholds ServerHello should time out");

        assert!(matches!(error, crate::TlsError::Timeout { .. }));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn handshake_only_rejects_invalid_cipher_hexcode_before_network_access() {
        let err = tester()
            .test_cipher_handshake_only(&cipher("xyz"), Protocol::TLS12, None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Invalid cipher hexcode"));
    }

    #[tokio::test]
    async fn all_ip_preference_probe_returns_none_for_a_short_server_hello() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut client_hello = [0; 4096];
            assert!(stream.read(&mut client_hello).await.unwrap() > 0);
            stream
                .write_all(&[0x16, 0x03, 0x03, 0, 1, 0])
                .await
                .unwrap();
        });
        let target = crate::utils::network::Target::with_ips(
            "example.test".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .unwrap();
        let tester = CipherTester::new(target).with_test_all_ips(true);

        assert_eq!(
            tester
                .get_server_chosen_cipher(Protocol::TLS12, &[0xc02f])
                .await
                .unwrap(),
            None
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn rdp_preference_probe_negotiates_x224_before_tls() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut rdp_request = [0; 19];
            stream.read_exact(&mut rdp_request).await.unwrap();
            assert_eq!(rdp_request[5], 0xe0, "client should send X.224 CR_TPDU");
            stream
                .write_all(&[
                    0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0, 0, 0, 0, 0, 0x02, 0x00, 0x08, 0x00,
                    0x01, 0x00, 0x00, 0x00,
                ])
                .await
                .unwrap();

            let mut client_hello = [0; 4096];
            assert!(stream.read(&mut client_hello).await.unwrap() > 0);
            assert_eq!(client_hello[0], CONTENT_TYPE_HANDSHAKE);
            stream
                .write_all(&[0x16, 0x03, 0x03, 0, 1, 0])
                .await
                .unwrap();
        });
        let target = crate::utils::network::Target::with_ips(
            "example.test".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .unwrap();
        let tester =
            CipherTester::new(target).with_starttls(Some(crate::starttls::StarttlsProtocol::RDP));

        assert_eq!(
            tester
                .get_server_chosen_cipher(Protocol::TLS12, &[0xc02f])
                .await
                .unwrap(),
            None
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn all_ip_preference_probe_returns_the_last_connection_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let target = crate::utils::network::Target {
            hostname: "example.test".to_string(),
            port,
            ip_addresses: vec!["127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap()],
        };
        let tester = CipherTester::new(target).with_test_all_ips(true);

        assert!(
            tester
                .get_server_chosen_cipher(Protocol::TLS12, &[0xc02f])
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn all_ip_preference_probe_rejects_a_target_without_addresses() {
        let target = crate::utils::network::Target {
            hostname: "example.test".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        };
        let tester = CipherTester::new(target).with_test_all_ips(true);

        assert!(matches!(
            tester
                .get_server_chosen_cipher(Protocol::TLS12, &[0xc02f])
                .await,
            Err(crate::TlsError::NoSocketAddresses)
        ));
    }

    #[test]
    fn parses_server_hello_cipher_and_rejects_bad_or_truncated_records() {
        assert_eq!(
            CipherTester::parse_server_hello_cipher(
                &[0; SERVER_HELLO_MIN_SIZE],
                SERVER_HELLO_MIN_SIZE - 1
            )
            .unwrap(),
            None
        );

        let mut response = vec![0; CIPHER_SUITE_BASE_OFFSET + 4];
        response[0] = CONTENT_TYPE_HANDSHAKE;
        response[5] = HANDSHAKE_TYPE_SERVER_HELLO;
        response[SESSION_ID_LENGTH_OFFSET] = 2;
        response[CIPHER_SUITE_BASE_OFFSET + 2..CIPHER_SUITE_BASE_OFFSET + 4]
            .copy_from_slice(&0xc02f_u16.to_be_bytes());
        assert_eq!(
            CipherTester::parse_server_hello_cipher(&response, response.len()).unwrap(),
            Some(0xc02f)
        );

        let mut bad_header = response.clone();
        bad_header[0] = 0;
        assert!(CipherTester::parse_server_hello_cipher(&bad_header, bad_header.len()).is_err());

        let mut bad_session_id = response.clone();
        bad_session_id[SESSION_ID_LENGTH_OFFSET] = 33;
        assert!(
            CipherTester::parse_server_hello_cipher(&bad_session_id, bad_session_id.len()).is_err()
        );
        assert!(CipherTester::parse_server_hello_cipher(&response, response.len() + 1).is_err());

        let mut truncated_cipher = response;
        truncated_cipher.truncate(CIPHER_SUITE_BASE_OFFSET + 1);
        assert!(
            CipherTester::parse_server_hello_cipher(&truncated_cipher, truncated_cipher.len())
                .is_err()
        );
    }
}
