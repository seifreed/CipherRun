//! SSLv2 cipher enumeration.
//!
//! SSLv2 kinds are 24-bit values that a TLS ClientHello cannot carry, and an
//! SSLv2 server does not pick one: its SERVER-HELLO lists every kind it shares
//! with the client. One CLIENT-HELLO offering every known kind therefore
//! enumerates the server's SSLv2 suites (as `openssl s_client -ssl2` shows in
//! "Ciphers common between both SSL endpoints").

use super::{CipherTester, ProtocolCipherSummary, Result, timeout};
use crate::ciphers::CipherSuite;
use crate::data::cipher_db;
use crate::protocols::Protocol;
use crate::protocols::tester::sslv2_wire::{self, Sslv2Reply};
use std::collections::BTreeSet;
use tokio::io::AsyncWriteExt;

impl CipherTester {
    /// Enumerate the SSLv2 suites the server enables. SSLv2 has no server
    /// preference, so the summary is never server-ordered.
    pub(super) async fn test_sslv2_ciphers(&self) -> Result<ProtocolCipherSummary> {
        let offered = sslv2_cipher_suites()?;
        let kinds: Vec<[u8; 3]> = offered.iter().map(|(kind, _)| *kind).collect();
        let addrs = self.target.socket_addrs();
        let probed = if self.test_all_ips {
            addrs.as_slice()
        } else {
            addrs.get(..1).unwrap_or_default()
        };

        let mut shared = BTreeSet::new();
        let mut failed_probes = 0;
        let mut handshake_times = Vec::new();
        for addr in probed {
            let start = std::time::Instant::now();
            match self.sslv2_shared_kinds(*addr, &kinds).await {
                Ok(server_kinds) => {
                    if !server_kinds.is_empty() {
                        handshake_times
                            .push(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX));
                    }
                    shared.extend(server_kinds);
                }
                Err(error) => {
                    failed_probes += 1;
                    #[rustfmt::skip]
                    tracing::debug!(event_name = "cipher_test.sslv2.probe_failed", error_type = "handshake", error_code = error.observability_code(), outcome = "failed", "SSLv2 cipher enumeration probe failed");
                }
            }
        }

        let supported: Vec<CipherSuite> = offered
            .into_iter()
            .filter(|(kind, _)| shared.contains(kind))
            .map(|(_, cipher)| cipher)
            .collect();
        #[rustfmt::skip]
        tracing::debug!(event_name = "cipher_test.sslv2.enumerated", supported_cipher_count = supported.len(), failed_probes, outcome = "completed", "SSLv2 cipher enumeration finished");

        let counts = self.calculate_cipher_counts(&supported);
        Ok(ProtocolCipherSummary {
            protocol: Protocol::SSLv2,
            supported_ciphers: supported,
            server_ordered: false,
            cipher_order: crate::ciphers::tester::CipherOrder::Client,
            server_preference: Vec::new(),
            preferred_cipher: None,
            counts,
            avg_handshake_time_ms: super::orchestration::average_handshake_time(&handshake_times),
            failed_probes,
        })
    }

    /// The SSLv2 kinds `addr` lists in its SERVER-HELLO for an offer of
    /// `kinds`. An SSLv2 ERROR or a TLS answer means no shared kind; a close,
    /// timeout or malformed reply is an error (the enumeration is incomplete).
    async fn sslv2_shared_kinds(
        &self,
        addr: std::net::SocketAddr,
        kinds: &[[u8; 3]],
    ) -> Result<Vec<[u8; 3]>> {
        let mut stream = crate::utils::network::connect_with_timeout(
            addr,
            self.connect_timeout,
            self.retry_config.as_ref(),
        )
        .await?;
        self.negotiate_probe_starttls(&mut stream).await?;

        let client_hello = sslv2_wire::build_client_hello_offering(kinds)?;
        let response = timeout(self.read_timeout, async {
            stream.write_all(&client_hello).await?;
            sslv2_wire::read_complete_record(
                &mut stream,
                sslv2_wire::MAX_RECORD_WITH_HEADER,
                self.read_timeout,
            )
            .await
        })
        .await
        .map_err(|_| crate::TlsError::Timeout {
            duration: Some(self.read_timeout),
        })??;

        match sslv2_wire::parse_reply(&response) {
            Sslv2Reply::ServerHello(server_kinds) => Ok(server_kinds),
            Sslv2Reply::Refused => Ok(Vec::new()),
            Sslv2Reply::Unusable(details) => Err(crate::TlsError::UnexpectedResponse {
                details: format!("SSLv2 cipher probe: {details}"),
            }),
        }
    }
}

/// Every SSLv2 suite of the cipher database with its 3-byte kind, in kind
/// order.
fn sslv2_cipher_suites() -> Result<Vec<([u8; 3], CipherSuite)>> {
    let mut suites = Vec::new();
    for cipher in cipher_db()?.get_all_ciphers() {
        if cipher.protocol.eq_ignore_ascii_case("SSLv2") {
            suites.push((sslv2_kind(&cipher.hexcode)?, cipher));
        }
    }
    suites.sort_by_key(|(kind, _)| *kind);
    Ok(suites)
}

/// The 3-byte SSLv2 kind of a cipher database hexcode such as `0700c0`.
fn sslv2_kind(hexcode: &str) -> Result<[u8; 3]> {
    match u32::from_str_radix(hexcode, 16) {
        Ok(kind) if kind <= 0x00ff_ffff => {
            let [_, high, mid, low] = kind.to_be_bytes();
            Ok([high, mid, low])
        }
        _ => Err(crate::TlsError::ParseError {
            message: format!("Invalid SSLv2 cipher kind '{hexcode}'"),
        }),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::network::Target;
    use std::net::IpAddr;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    /// A SERVER-HELLO (2-byte header) listing `kinds`, with a 3-byte
    /// certificate and a 16-byte connection id.
    fn server_hello(kinds: &[[u8; 3]]) -> Vec<u8> {
        let specs: Vec<u8> = kinds.iter().flatten().copied().collect();
        let mut body = vec![0x04, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03];
        body.extend_from_slice(&u16::try_from(specs.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&[0x00, 0x10]);
        body.extend_from_slice(&[0xAA; 3]);
        body.extend_from_slice(&specs);
        body.extend_from_slice(&[0xBB; 16]);
        let mut record = vec![0x80 | (body.len() >> 8) as u8, body.len() as u8];
        record.extend_from_slice(&body);
        record
    }

    /// One-connection SSLv2 peer that records the offered kinds and answers
    /// with `reply` (the offered kinds filtered by `enabled` when `None`).
    async fn spawn_sslv2_server(
        enabled: &'static [[u8; 3]],
        reply: Option<Vec<u8>>,
    ) -> (Target, tokio::task::JoinHandle<Vec<[u8; 3]>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut hello = vec![0u8; 512];
            let n = socket.read(&mut hello).await.unwrap();
            let spec_len = usize::from(u16::from_be_bytes([hello[5], hello[6]]));
            let offered = hello[11..(11 + spec_len).min(n)]
                .as_chunks::<3>()
                .0
                .to_vec();
            let reply = reply.unwrap_or_else(|| {
                let shared: Vec<[u8; 3]> = offered
                    .iter()
                    .copied()
                    .filter(|kind| enabled.contains(kind))
                    .collect();
                server_hello(&shared)
            });
            socket.write_all(&reply).await.unwrap();
            offered
        });
        let target =
            Target::with_ips("localhost".into(), port, vec![IpAddr::from([127, 0, 0, 1])]).unwrap();
        (target, server)
    }

    fn tester(target: Target) -> CipherTester {
        CipherTester::new(target)
            .with_connect_timeout(Duration::from_millis(500))
            .with_read_timeout(Duration::from_millis(500))
    }

    #[tokio::test]
    async fn sslv2_enumeration_lists_every_kind_the_server_hello_shares() {
        // Regression: SSLv2 suites were probed one by one with a TLS
        // ClientHello (only NULL-MD5's kind fits 16 bits), so an SSLv2 server
        // enabling nine suites showed "0 ciphers, 1 probe failed".
        const ENABLED: &[[u8; 3]] = &[[0x07, 0x00, 0xC0], [0x01, 0x00, 0x80], [0x02, 0x00, 0x80]];
        let (target, server) = spawn_sslv2_server(ENABLED, None).await;

        let summary = tester(target).test_sslv2_ciphers().await.unwrap();
        let offered = server.await.unwrap();

        let hexcodes: Vec<&str> = summary
            .supported_ciphers
            .iter()
            .map(|cipher| cipher.hexcode.as_str())
            .collect();
        assert_eq!(hexcodes, ["010080", "020080", "0700c0"]);
        assert_eq!(summary.protocol, Protocol::SSLv2);
        assert_eq!(summary.failed_probes, 0);
        assert!(!summary.server_ordered);
        assert!(summary.server_preference.is_empty());
        assert!(summary.preferred_cipher.is_none());
        assert_eq!(summary.counts.total, 3);
        assert!(summary.avg_handshake_time_ms.is_some());
        assert_eq!(offered.len(), sslv2_cipher_suites().unwrap().len());
    }

    #[tokio::test]
    async fn sslv2_error_reply_means_no_shared_suite() {
        let (target, server) =
            spawn_sslv2_server(&[], Some(vec![0x80, 0x03, 0x00, 0x00, 0x01])).await;

        let summary = tester(target).test_sslv2_ciphers().await.unwrap();
        server.await.unwrap();

        assert!(summary.supported_ciphers.is_empty());
        assert_eq!(summary.failed_probes, 0);
        assert!(summary.avg_handshake_time_ms.is_none());
    }

    #[tokio::test]
    async fn sslv2_unusable_reply_is_a_failed_probe() {
        let (target, server) =
            spawn_sslv2_server(&[], Some(vec![0x80, 0x03, 0x04, 0x00, 0x01])).await;

        let summary = tester(target).test_sslv2_ciphers().await.unwrap();
        server.await.unwrap();

        assert!(summary.supported_ciphers.is_empty());
        assert_eq!(summary.failed_probes, 1);
        assert!(summary.not_enumerated());
    }

    #[tokio::test]
    async fn sslv2_enumeration_unions_every_ip_in_all_ip_mode() {
        let (target, server) = spawn_sslv2_server(&[[0x01, 0x00, 0x80]], None).await;
        let mut ip_addresses = target.ip_addresses.clone();
        // Nothing listens on this loopback alias's port: a failed probe.
        ip_addresses.push(IpAddr::from([127, 0, 0, 2]));
        let target = Target {
            ip_addresses,
            ..target
        };

        let summary = tester(target)
            .with_test_all_ips(true)
            .test_sslv2_ciphers()
            .await
            .unwrap();
        server.await.unwrap();

        assert_eq!(summary.supported_ciphers.len(), 1);
        assert_eq!(summary.failed_probes, 1);
    }

    #[tokio::test]
    async fn sslv2_silent_server_is_a_failed_probe() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut hello = [0u8; 512];
            assert!(socket.read(&mut hello).await.unwrap() > 0);
            tokio::time::sleep(Duration::from_millis(300)).await;
        });
        let target =
            Target::with_ips("localhost".into(), port, vec![IpAddr::from([127, 0, 0, 1])]).unwrap();

        let summary = tester(target)
            .with_read_timeout(Duration::from_millis(50))
            .test_sslv2_ciphers()
            .await
            .unwrap();
        server.await.unwrap();

        assert!(summary.not_enumerated());
    }

    #[tokio::test]
    async fn sslv2_trickling_server_hits_the_probe_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut hello = [0u8; 512];
            assert!(socket.read(&mut hello).await.unwrap() > 0);
            // A long record sent one byte at a time: every read finishes
            // within the per-read timeout, the whole reply does not.
            for byte in [0x80u8, 0x40, 0x04, 0x00, 0x01, 0x00, 0x02, 0x00] {
                if socket.write_all(&[byte]).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        });

        let error = tester(
            Target::with_ips("localhost".into(), port, vec![IpAddr::from([127, 0, 0, 1])]).unwrap(),
        )
        .with_read_timeout(Duration::from_millis(100))
        .sslv2_shared_kinds(
            std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            &[[0x01, 0x00, 0x80]],
        )
        .await
        .unwrap_err();
        server.await.unwrap();

        assert!(matches!(error, crate::TlsError::Timeout { .. }));
    }

    #[tokio::test]
    async fn sslv2_enumeration_without_addresses_probes_nothing() {
        let target = Target {
            hostname: "example.test".into(),
            port: 443,
            ip_addresses: Vec::new(),
        };

        let summary = tester(target).test_sslv2_ciphers().await.unwrap();

        assert!(summary.supported_ciphers.is_empty());
        assert_eq!(summary.failed_probes, 0);
    }

    #[test]
    fn sslv2_cipher_suites_are_three_byte_kinds_in_order() {
        let suites = sslv2_cipher_suites().unwrap();
        assert!(suites.iter().any(|(kind, _)| *kind == [0x07, 0x00, 0xC0]));
        assert!(suites.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert_eq!(sslv2_kind("ff8010").unwrap(), [0xff, 0x80, 0x10]);
        assert!(sslv2_kind("1000000").is_err());
        assert!(sslv2_kind("zz").is_err());
    }
}
