use super::{CIPHER_SUITE_BASE_OFFSET, SERVER_HELLO_MIN_SIZE, SESSION_ID_LENGTH_OFFSET};
use super::{
    CONTENT_TYPE_HANDSHAKE, CipherOrder, CipherTester, HANDSHAKE_TYPE_SERVER_HELLO, Result,
    TlsConnectionPool, timeout,
};
use crate::ciphers::CipherSuite;
use crate::protocols::{Protocol, handshake::ClientHelloBuilder};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;

/// The classified probes of one suite list: the analyzer, the offered
/// hexcodes and the suites in that order.
type ProbedOrder = (super::CipherPreferenceAnalyzer, Vec<u16>, Vec<CipherSuite>);

/// Servers with ChaCha20 priority (OpenSSL's PrioritizeChaCha, used by
/// github.com among others) pick ChaCha20 whenever the client lists it
/// first. Reversing an id-sorted list puts ChaCha20 (0xcca8, 0x1303) first,
/// so such a server looked as if it followed the client. Offer ChaCha20 last
/// and reorder only the other suites, as SSL Labs does before it tests
/// ChaCha20 preference separately. Returns how many leading suites may be
/// reordered, the suites in offer order and their wire hexcodes.
fn chacha_last(supported_ciphers: &[CipherSuite]) -> Result<(usize, Vec<CipherSuite>, Vec<u16>)> {
    let (other, chacha): (Vec<CipherSuite>, Vec<CipherSuite>) = supported_ciphers
        .iter()
        .cloned()
        .partition(|cipher| !cipher.iana_name.to_ascii_uppercase().contains("CHACHA20"));
    let reorderable = if other.len() >= 2 {
        other.len()
    } else {
        supported_ciphers.len()
    };
    let ordered: Vec<CipherSuite> = other.into_iter().chain(chacha).collect();
    let hexcodes = ordered
        .iter()
        .map(|cipher| {
            u16::from_str_radix(&cipher.hexcode, 16).map_err(|error| crate::TlsError::ParseError {
                message: format!("Invalid cipher hexcode '{}': {}", cipher.hexcode, error),
            })
        })
        .collect::<Result<_>>()?;
    Ok((reorderable, ordered, hexcodes))
}

/// Whether the server chose one of the suites the probe offered. A
/// ServerHello must carry a suite from the client's list (RFC 8446 §4.1.3,
/// RFC 5246 §7.4.1.3), so any other answer says nothing about the order the
/// server applies to the offered suites and counts as no selection.
fn offered_choice(protocol: Protocol, offered: &[u16], choice: u16) -> bool {
    let was_offered = offered.contains(&choice);
    if !was_offered {
        #[rustfmt::skip]
        tracing::debug!(event_name = "cipher.preference_probe.unoffered_choice", protocol = protocol.name(), server_choice = choice, offered_cipher_count = offered.len(), outcome = "no_selection", "Server chose a cipher suite the probe did not offer");
    }
    was_offered
}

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

    /// Classify who picks the suite and, for a server order, recover it.
    /// Fewer than two suites leave nothing to order and report `Client`, as
    /// before; mixed probe choices report `Undetermined` with no order.
    ///
    /// A server with several certificates (RSA and ECDSA) picks the
    /// certificate first and then a suite that it can authenticate, so on a
    /// mixed list even a server that follows the client answers with a suite
    /// of its preferred key type rather than the first one offered. When the
    /// suites span several authentication types, each type with at least two
    /// suites is probed on its own, where every offered suite matches the one
    /// certificate it selects, and the order is the one they all agree on.
    pub(super) async fn determine_server_preference(
        &self,
        protocol: Protocol,
        supported_ciphers: &[CipherSuite],
    ) -> Result<(CipherOrder, Vec<String>)> {
        let mut families: Vec<(String, Vec<CipherSuite>)> = Vec::new();
        for cipher in supported_ciphers {
            let family = cipher.authentication.to_ascii_uppercase();
            match families.iter_mut().find(|(name, _)| *name == family) {
                Some((_, suites)) => suites.push(cipher.clone()),
                None => families.push((family, vec![cipher.clone()])),
            }
        }
        let authentication_types = families.len();
        families.retain(|(_, suites)| suites.len() >= 2);
        if authentication_types < 2 || families.is_empty() {
            return self
                .determine_order_of_suites(protocol, supported_ciphers)
                .await;
        }

        let mut orders = Vec::new();
        for (family, suites) in &families {
            let (order, _) = self.probe_order(protocol, suites).await?;
            #[rustfmt::skip]
            tracing::debug!(event_name = "cipher.preference.authentication_family", protocol = protocol.name(), authentication = family.as_str(), offered_cipher_count = suites.len(), outcome = ?order, "Cipher preference classified within one authentication type");
            orders.push(order);
        }
        let order = if orders.iter().all(|order| *order == orders[0]) {
            orders[0]
        } else {
            CipherOrder::Undetermined
        };
        if order != CipherOrder::Server {
            return Ok((order, Vec::new()));
        }

        let (_, _, cipher_hexcodes) = chacha_last(supported_ciphers)?;
        let preference = self
            .eliminate_preference_order(protocol, None, &cipher_hexcodes)
            .await;
        Ok((order, preference))
    }

    /// Classify the order of one list of suites and, for a server order,
    /// recover it by elimination.
    async fn determine_order_of_suites(
        &self,
        protocol: Protocol,
        supported_ciphers: &[CipherSuite],
    ) -> Result<(CipherOrder, Vec<String>)> {
        let (order, probed) = self.probe_order(protocol, supported_ciphers).await?;
        let Some((analyzer, cipher_hexcodes, ordered_ciphers)) = probed else {
            return Ok((order, Vec::new()));
        };
        if order != CipherOrder::Server {
            return Ok((order, Vec::new()));
        }

        let preference = match analyzer.first_choice() {
            Some(first) => {
                self.eliminate_preference_order(protocol, Some(first), &cipher_hexcodes)
                    .await
            }
            None => analyzer.build_preference_order(&ordered_ciphers),
        };
        Ok((order, preference))
    }

    /// Probe three orderings of the suites and classify the server's
    /// choices. Returns the analyzer, the offered hexcodes and the suites in
    /// that order when at least two suites were probed.
    async fn probe_order(
        &self,
        protocol: Protocol,
        supported_ciphers: &[CipherSuite],
    ) -> Result<(CipherOrder, Option<ProbedOrder>)> {
        if supported_ciphers.is_empty() {
            return Ok((CipherOrder::Client, None));
        }

        let (reorderable, ordered_ciphers, cipher_hexcodes) = chacha_last(supported_ciphers)?;
        if cipher_hexcodes.len() < 2 {
            return Ok((CipherOrder::Client, None));
        }

        let (first_choice, second_choice, third_choice, reversed, rotated) = self
            .run_preference_tests(protocol, &cipher_hexcodes, reorderable)
            .await?;

        let analyzer = super::CipherPreferenceAnalyzer::new(
            first_choice,
            second_choice,
            third_choice,
            cipher_hexcodes.clone(),
            reversed,
            rotated,
        );
        let order = analyzer.classify();
        Ok((order, Some((analyzer, cipher_hexcodes, ordered_ciphers))))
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
        first_choice: Option<u16>,
        cipher_hexcodes: &[u16],
    ) -> Vec<String> {
        let mut order: Vec<u16> = first_choice.into_iter().collect();
        let mut remaining: Vec<u16> = cipher_hexcodes
            .iter()
            .copied()
            .filter(|cipher| !order.contains(cipher))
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

    /// Probe the original order, then orders with the first `reorderable`
    /// suites reversed and rotated; the suites after them stay last.
    async fn run_preference_tests(
        &self,
        protocol: Protocol,
        cipher_hexcodes: &[u16],
        reorderable: usize,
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
        reversed[..reorderable].reverse();
        let second_choice = self.get_server_chosen_cipher(protocol, &reversed).await?;
        #[rustfmt::skip]
        tracing::debug!(event_name = "cipher.preference_probe.completed", protocol = protocol.name(), order = "reversed", offered_cipher_count = reversed.len(), server_choice = second_choice, outcome = if second_choice.is_some() { "selected" } else { "no_selection" }, "Cipher preference probe completed");

        let (third_choice, rotated) = if cipher_hexcodes.len() >= 3 {
            let mut rotated = cipher_hexcodes.to_vec();
            rotated[..reorderable].rotate_right(1);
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
        let addr = crate::utils::target_addrs::first_socket_addr(&self.target)?;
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
            crate::starttls::protocols::negotiate_starttls_paced(
                addr,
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
        let client_hello = builder
            .build_with_group_defaults(sni_hostname.as_deref(), self.tls13_post_quantum_groups)?;

        let choice = match timeout(self.read_timeout, async {
            stream.write_all(&client_hello).await?;
            let response = Self::read_cipher_probe_response(&mut stream).await?;
            Self::parse_server_hello_cipher(&response, response.len())
        })
        .await
        {
            Ok(result) => result?,
            Err(_) => {
                return Err(crate::TlsError::Timeout {
                    duration: Some(self.read_timeout),
                });
            }
        };
        Ok(choice.filter(|choice| offered_choice(protocol, cipher_hexcodes, *choice)))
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

    fn named_cipher(hexcode: &str, iana_name: &str) -> CipherSuite {
        CipherSuite {
            iana_name: iana_name.to_string(),
            ..cipher(hexcode)
        }
    }

    /// The cipher suites a raw ClientHello offers, in order.
    fn offered_ciphers(client_hello: &[u8]) -> Vec<u16> {
        let session_id_len = client_hello[43] as usize;
        let list_start = 44 + session_id_len;
        let list_len =
            u16::from_be_bytes([client_hello[list_start], client_hello[list_start + 1]]) as usize;
        client_hello[list_start + 2..list_start + 2 + list_len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_be_bytes(*pair))
            .collect()
    }

    /// A local server answering every probe with `choose(offered)`, until no
    /// probe connects for a second. Returns the ciphers offered per probe.
    fn spawn_choosing_server(
        listener: TcpListener,
        choose: fn(&[u16]) -> u16,
    ) -> tokio::task::JoinHandle<Vec<Vec<u16>>> {
        tokio::spawn(async move {
            let mut probes = Vec::new();
            while let Ok(accepted) =
                tokio::time::timeout(std::time::Duration::from_secs(1), listener.accept()).await
            {
                let (mut stream, _) = accepted.unwrap();
                let mut client_hello = [0; 4096];
                let bytes_read = stream.read(&mut client_hello).await.unwrap();
                let offered = offered_ciphers(&client_hello[..bytes_read]);
                let mut response = vec![0; CIPHER_SUITE_BASE_OFFSET + 2];
                response[0] = CONTENT_TYPE_HANDSHAKE;
                let record_length = (response.len() - 5) as u16;
                response[3..5].copy_from_slice(&record_length.to_be_bytes());
                response[5] = HANDSHAKE_TYPE_SERVER_HELLO;
                response[CIPHER_SUITE_BASE_OFFSET..]
                    .copy_from_slice(&choose(&offered).to_be_bytes());
                stream.write_all(&response).await.unwrap();
                probes.push(offered);
            }
            probes
        })
    }

    async fn local_target(listener: &TcpListener) -> crate::utils::network::Target {
        let addr = listener.local_addr().unwrap();
        crate::utils::network::Target::with_ips(
            "example.test".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .unwrap()
    }

    #[tokio::test]
    async fn preference_probe_detects_server_order_with_chacha20_priority() {
        // github.com (SSL Labs: server-preferred order, ChaCha20 preference):
        // its own order is AES128-GCM, ChaCha20, AES256-GCM, but it picks
        // ChaCha20 whenever the client lists it first.
        fn chacha_priority(offered: &[u16]) -> u16 {
            if offered[0] == 0x1303 {
                return 0x1303;
            }
            *[0x1301, 0x1303, 0x1302]
                .iter()
                .find(|cipher| offered.contains(cipher))
                .unwrap()
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = local_target(&listener).await;
        let server = spawn_choosing_server(listener, chacha_priority);

        let order = CipherTester::new(target)
            .determine_server_preference(
                Protocol::TLS13,
                &[
                    named_cipher("1301", "TLS_AES_128_GCM_SHA256"),
                    named_cipher("1302", "TLS_AES_256_GCM_SHA384"),
                    named_cipher("1303", "TLS_CHACHA20_POLY1305_SHA256"),
                ],
            )
            .await
            .unwrap();

        let probes = server.await.unwrap();
        assert_eq!(order.0, CipherOrder::Server);
        assert_eq!(order.1, ["1301", "1303", "1302"]);
        // ChaCha20 was never offered first, so the priority rule never fired.
        assert!(probes.iter().all(|offered| offered[0] != 0x1303));
    }

    #[tokio::test]
    async fn preference_probe_keeps_client_order_with_a_single_non_chacha_suite() {
        // With only one other suite, ChaCha20 must still be reordered, or
        // every probe would offer the same list and a server that simply
        // follows the client would look like it enforces an order.
        fn client_first(offered: &[u16]) -> u16 {
            offered[0]
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = local_target(&listener).await;
        let server = spawn_choosing_server(listener, client_first);

        let order = CipherTester::new(target)
            .determine_server_preference(
                Protocol::TLS12,
                &[
                    named_cipher("c02f", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
                    named_cipher("cca8", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
                ],
            )
            .await
            .unwrap();

        let probes = server.await.unwrap();
        assert_eq!(order, (CipherOrder::Client, Vec::new()));
        assert_eq!(probes, [vec![0xc02f, 0xcca8], vec![0xcca8, 0xc02f]]);
    }

    fn ecdsa_cipher(hexcode: &str) -> CipherSuite {
        CipherSuite {
            iana_name: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256".to_string(),
            authentication: "ECDSA".to_string(),
            ..cipher(hexcode)
        }
    }

    /// ECDSA c02b/c02c and RSA c02f/c030, in id order.
    fn dual_certificate_suites() -> Vec<CipherSuite> {
        vec![
            ecdsa_cipher("c02b"),
            ecdsa_cipher("c02c"),
            cipher("c02f"),
            cipher("c030"),
        ]
    }

    async fn dual_certificate_order(
        suites: &[CipherSuite],
        choose: fn(&[u16]) -> u16,
    ) -> ((CipherOrder, Vec<String>), Vec<Vec<u16>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = local_target(&listener).await;
        let server = spawn_choosing_server(listener, choose);
        let order = CipherTester::new(target)
            .determine_server_preference(Protocol::TLS12, suites)
            .await
            .unwrap();
        (order, server.await.unwrap())
    }

    const ECDSA_SUITES: [u16; 2] = [0xc02b, 0xc02c];

    #[tokio::test]
    async fn preference_probe_reads_a_dual_certificate_server_following_the_client() {
        // wiz.world (SSL Labs: no server order) serves RSA and ECDSA
        // certificates, picks ECDSA whenever the client accepts it and then
        // the client's first ECDSA suite, so on the mixed list the reversed
        // order got c02c instead of the first offered c030.
        fn ecdsa_first_then_client(offered: &[u16]) -> u16 {
            *offered
                .iter()
                .find(|cipher| ECDSA_SUITES.contains(cipher))
                .unwrap_or(&offered[0])
        }
        let (order, probes) =
            dual_certificate_order(&dual_certificate_suites(), ecdsa_first_then_client).await;

        assert_eq!(order, (CipherOrder::Client, Vec::new()));
        // Each authentication type is probed on its own.
        assert!(probes.iter().all(|offered| offered.len() == 2));
        assert_eq!(probes.len(), 4);
    }

    #[tokio::test]
    async fn preference_probe_orders_a_dual_certificate_server_enforcing_its_order() {
        fn server_list(offered: &[u16]) -> u16 {
            *[0xc02c, 0xc030, 0xc02b, 0xc02f]
                .iter()
                .find(|cipher| offered.contains(cipher))
                .unwrap()
        }
        let (order, probes) = dual_certificate_order(&dual_certificate_suites(), server_list).await;

        assert_eq!(order.0, CipherOrder::Server);
        assert_eq!(order.1, ["c02c", "c030", "c02b", "c02f"]);
        // Two probes per type, then elimination over the full list.
        assert_eq!(probes[4], [0xc02b, 0xc02c, 0xc02f, 0xc030]);
        assert_eq!(probes.len(), 7);
    }

    #[tokio::test]
    async fn preference_probe_reports_disagreeing_authentication_types_as_undetermined() {
        // ECDSA suites follow the server's order, RSA suites the client's.
        fn ecdsa_server_rsa_client(offered: &[u16]) -> u16 {
            if offered.contains(&0xc02c) {
                0xc02c
            } else {
                offered[0]
            }
        }
        let (order, _) =
            dual_certificate_order(&dual_certificate_suites(), ecdsa_server_rsa_client).await;

        assert_eq!(order, (CipherOrder::Undetermined, Vec::new()));
    }

    #[tokio::test]
    async fn preference_probe_skips_an_authentication_type_with_a_single_suite() {
        fn ecdsa_first_then_client(offered: &[u16]) -> u16 {
            *offered
                .iter()
                .find(|cipher| [0xc009, 0xc02b, 0xc02c].contains(cipher))
                .unwrap_or(&offered[0])
        }
        let suites = [
            ecdsa_cipher("c009"),
            ecdsa_cipher("c02b"),
            ecdsa_cipher("c02c"),
            cipher("c02f"),
        ];
        let (order, probes) = dual_certificate_order(&suites, ecdsa_first_then_client).await;

        assert_eq!(order, (CipherOrder::Client, Vec::new()));
        // Only the three ECDSA suites are probed: the lone RSA suite has
        // nothing to be ordered against.
        assert_eq!(probes.len(), 3);
        assert!(probes.iter().all(|offered| !offered.contains(&0xc02f)));
    }

    #[tokio::test]
    async fn preference_probe_probes_singleton_authentication_types_together() {
        // One RSA and one ECDSA suite: no type can be ordered on its own,
        // so the whole list is probed as before.
        fn client_first(offered: &[u16]) -> u16 {
            offered[0]
        }
        let suites = [ecdsa_cipher("c02b"), cipher("c02f")];
        let (order, probes) = dual_certificate_order(&suites, client_first).await;

        assert_eq!(order, (CipherOrder::Client, Vec::new()));
        assert_eq!(probes, [vec![0xc02b, 0xc02f], vec![0xc02f, 0xc02b]]);
    }

    #[tokio::test]
    async fn preference_probe_reports_mixed_choices_as_undetermined() {
        // Neither the server's own order (the picks differ) nor the client's
        // (the first and reversed probes do not get the first offered suite):
        // such a server must not read as "Client chooses cipher order".
        fn second_offered(offered: &[u16]) -> u16 {
            offered[1]
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = local_target(&listener).await;
        let server = spawn_choosing_server(listener, second_offered);

        let order = CipherTester::new(target)
            .determine_server_preference(
                Protocol::TLS12,
                &[cipher("c013"), cipher("c02f"), cipher("c030")],
            )
            .await
            .unwrap();

        assert_eq!(server.await.unwrap().len(), 3);
        assert_eq!(order, (CipherOrder::Undetermined, Vec::new()));
    }

    #[tokio::test]
    async fn preference_probe_does_not_rank_a_suite_the_client_never_offered() {
        // A ServerHello must carry a suite from the client's list (RFC 8446
        // §4.1.3, RFC 5246 §7.4.1.3). A server that always answers with one
        // it was not offered does not enforce an order among the offered
        // suites, and the unoffered one is not its preferred suite.
        fn unoffered(_offered: &[u16]) -> u16 {
            0x009c
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = local_target(&listener).await;
        let server = spawn_choosing_server(listener, unoffered);
        let (logs, guard) = crate::test_tracing::capture_json_logs();

        let order = CipherTester::new(target)
            .determine_server_preference(
                Protocol::TLS12,
                &[cipher("c02f"), cipher("c030"), cipher("c031")],
            )
            .await
            .unwrap();
        drop(guard);

        assert_eq!(server.await.unwrap().len(), 3);
        assert_eq!(order, (CipherOrder::Undetermined, Vec::new()));
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        assert!(
            logs.lines().any(|line| line
                .contains(r#""event_name":"cipher.preference_probe.unoffered_choice""#)
                && line.contains(r#""server_choice":156"#)),
            "{logs}"
        );
    }

    #[tokio::test]
    async fn preference_probe_skips_empty_and_single_cipher_lists() {
        assert_eq!(
            tester()
                .determine_server_preference(Protocol::TLS12, &[])
                .await
                .unwrap(),
            (CipherOrder::Client, Vec::new())
        );
        assert_eq!(
            tester()
                .determine_server_preference(Protocol::TLS12, &[cipher("c02f")])
                .await
                .unwrap(),
            (CipherOrder::Client, Vec::new())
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
        assert_eq!(order.0, CipherOrder::Server);
        assert_eq!(order.1, ["c02f", "c030", "c031"]);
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
        assert_eq!(order.0, CipherOrder::Server);
        assert_eq!(order.1, ["c030", "c02f", "c031"]);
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
    async fn preference_probe_returns_none_for_a_short_server_hello() {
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
        let tester = CipherTester::new(target);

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
    async fn preference_probe_returns_the_connection_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let target = crate::utils::network::Target {
            hostname: "example.test".to_string(),
            port,
            ip_addresses: vec!["127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap()],
        };
        let tester = CipherTester::new(target);

        assert!(
            tester
                .get_server_chosen_cipher(Protocol::TLS12, &[0xc02f])
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn preference_probe_rejects_a_target_without_addresses() {
        let target = crate::utils::network::Target {
            hostname: "example.test".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        };
        let tester = CipherTester::new(target);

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
