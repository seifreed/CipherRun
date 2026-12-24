//! `--ech` probe: offer Encrypted ClientHello with the configuration the
//! target's HTTPS record publishes and report what the server did with it.
//! A rejection that carries `retry_configs` is retried once with them
//! (RFC 9849 §6.1.6).

use super::ProtocolTester;
use crate::Result;
use crate::protocols::ech::{self, EchAttempt, EchReport, EchStatus};
use std::{future::Future, net::SocketAddr, pin::Pin, time::Instant};
use tokio::time::timeout;

type EchLookupFuture<'a> = Pin<Box<dyn Future<Output = Result<Option<Vec<u8>>>> + Send + 'a>>;
type EchAttemptFuture<'a> = Pin<Box<dyn Future<Output = EchAttempt> + Send + 'a>>;
type EchLookup = for<'a> fn(&'a str, &'a [String]) -> EchLookupFuture<'a>;
type EchHandshake = for<'a> fn(&'a ProtocolTester, SocketAddr, &'a [u8]) -> EchAttemptFuture<'a>;

impl ProtocolTester {
    /// Probe ECH against the first address of the target.
    pub async fn probe_ech(&self) -> EchReport {
        self.probe_ech_with(published_config_lookup, ech_handshake_attempt)
            .await
    }

    /// `lookup` and `handshake` are plain function pointers so production
    /// and tests share one compiled copy of the probe.
    async fn probe_ech_with(&self, lookup: EchLookup, handshake: EchHandshake) -> EchReport {
        let started = Instant::now();
        let report = self.run_ech_probe(lookup, handshake).await;
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        tracing::info!(event_name = "ech.probe.completed", operation = "probe_ech", status = ?report.status, error_code = report.error_code.as_deref().unwrap_or("none"), published_configs = report.published_configs.len(), retry_configs_offered = report.retry_configs.is_some(), duration_ms, "ECH probe finished");
        report
    }

    async fn run_ech_probe(&self, lookup: EchLookup, handshake: EchHandshake) -> EchReport {
        // The HTTPS record belongs to the name the client connects to, like a
        // browser's lookup of the origin: `--sni-name` when given (an IP
        // target names its virtual host only that way), else the target host,
        // under `_<port>._https.` for a port other than 443.
        let record_name = ech::https_record_name(self.tls_server_name(), self.target.port);
        let config_list = match lookup(&record_name, &self.dns_resolvers).await {
            Ok(Some(list)) => list,
            Ok(None) => return EchReport::new(EchStatus::NotPublished, Vec::new()),
            Err(error) => {
                #[rustfmt::skip]
                tracing::warn!(event_name = "ech.dns_lookup.failed", error_code = error.observability_code(), outcome = "inconclusive", "ECH HTTPS record lookup failed");
                return EchReport::inconclusive(Vec::new(), "dns_lookup_failed");
            }
        };
        let Some(published) = ech::parse_config_list(&config_list) else {
            return EchReport::inconclusive(Vec::new(), "invalid_ech_config");
        };
        let Some(&ip) = self.target.ip_addresses.first() else {
            return EchReport::inconclusive(published, "no_address");
        };
        let addr = SocketAddr::new(ip, self.target.port);

        let retry_list = match handshake(self, addr, &config_list).await {
            EchAttempt::Accepted => return EchReport::new(EchStatus::Accepted, published),
            EchAttempt::Failed(code) => return EchReport::inconclusive(published, code),
            EchAttempt::Rejected {
                retry_configs: None,
            } => return EchReport::new(EchStatus::Rejected, published),
            EchAttempt::Rejected {
                retry_configs: Some(list),
            } => list,
        };
        let Some(retry_configs) = ech::parse_config_list(&retry_list) else {
            return EchReport::inconclusive(published, "invalid_retry_configs");
        };
        let mut report = match handshake(self, addr, &retry_list).await {
            EchAttempt::Accepted => EchReport::new(EchStatus::AcceptedAfterRetry, published),
            EchAttempt::Rejected { .. } => EchReport::new(EchStatus::Rejected, published),
            EchAttempt::Failed(code) => EchReport::inconclusive(published, code),
        };
        report.retry_configs = Some(retry_configs);
        report
    }

    /// One handshake offering ECH with `config_list`. The inner ClientHello
    /// names the target (or `--sni-name`); rustls puts the config's public
    /// name in the outer one.
    async fn ech_handshake(&self, addr: SocketAddr, config_list: &[u8]) -> EchAttempt {
        let connector = match ech::connector(config_list) {
            Ok(connector) => connector,
            Err(error) => {
                #[rustfmt::skip]
                tracing::warn!(event_name = "ech.config.unusable", error_code = error.observability_code(), outcome = "inconclusive", "No usable ECH configuration in the list");
                return EchAttempt::Failed("ech_config_unusable");
            }
        };
        let domain = match crate::utils::network::server_name_for_hostname(self.tls_server_name()) {
            Ok(domain) => domain,
            Err(error) => {
                #[rustfmt::skip]
                tracing::warn!(event_name = "ech.server_name.invalid", error_code = error.observability_code(), outcome = "inconclusive", "Target name cannot be sent in an ECH ClientHello");
                return EchAttempt::Failed("invalid_server_name");
            }
        };
        let Some(stream) = self.connect_tls_transport(addr).await else {
            return EchAttempt::Failed("connect_failed");
        };
        match timeout(self.read_timeout, connector.connect(domain, stream)).await {
            Ok(result) => ech::classify_handshake(result.map(ech::negotiated_ech_status)),
            Err(_) => EchAttempt::Failed("handshake_timeout"),
        }
    }
}

/// Production lookup: the `ech` parameter of the target's HTTPS record,
/// asked of the `--resolvers` servers when given.
fn published_config_lookup<'a>(hostname: &'a str, resolvers: &'a [String]) -> EchLookupFuture<'a> {
    Box::pin(ech::published_config_list(hostname, resolvers))
}

/// Production handshake: a real TLS connection offering ECH.
fn ech_handshake_attempt<'a>(
    tester: &'a ProtocolTester,
    addr: SocketAddr,
    config_list: &'a [u8],
) -> EchAttemptFuture<'a> {
    Box::pin(tester.ech_handshake(addr, config_list))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::ech::config_list_fixture as config_list;
    use crate::utils::network::Target;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::net::TcpListener;

    fn tester(port: u16) -> ProtocolTester {
        ProtocolTester::new(
            Target::with_ips(
                "ech.example".to_string(),
                port,
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            )
            .expect("test target should be valid"),
        )
        .with_read_timeout(std::time::Duration::from_secs(2))
    }

    fn published<'a>(_: &'a str, _: &'a [String]) -> EchLookupFuture<'a> {
        Box::pin(async { Ok(Some(config_list(1, "public.example"))) })
    }

    fn never_called(_: &ProtocolTester, _: SocketAddr, _: &[u8]) -> EchAttemptFuture<'static> {
        unreachable!("no handshake without a usable published config")
    }

    /// Regression: a scan of port 8443 used the port-443 HTTPS record, so
    /// it offered ECH where a browser finds no configuration.
    #[tokio::test]
    async fn lookup_asks_the_port_prefixed_name_off_port_443() {
        fn only_port_prefixed<'a>(name: &'a str, _: &'a [String]) -> EchLookupFuture<'a> {
            let found = name == "_8443._https.ech.example";
            Box::pin(async move { Ok(found.then(|| vec![0, 1])) })
        }
        let report = tester(8443)
            .probe_ech_with(only_port_prefixed, never_called)
            .await;
        assert_eq!(report.error_code.as_deref(), Some("invalid_ech_config"));
        let report = tester(443)
            .probe_ech_with(only_port_prefixed, never_called)
            .await;
        assert_eq!(report.status, EchStatus::NotPublished);
    }

    #[tokio::test]
    async fn lookup_outcomes_decide_without_a_handshake() {
        let tester = tester(443);
        let report = tester
            .probe_ech_with(|_, _| Box::pin(async { Ok(None) }), never_called)
            .await;
        assert_eq!(report, EchReport::new(EchStatus::NotPublished, Vec::new()));

        let report = tester
            .probe_ech_with(
                |_, _| Box::pin(async { Err(crate::TlsError::Other("dns".to_string())) }),
                never_called,
            )
            .await;
        assert_eq!(report.status, EchStatus::Inconclusive);
        assert_eq!(report.error_code.as_deref(), Some("dns_lookup_failed"));

        let report = tester
            .probe_ech_with(
                |_, _| Box::pin(async { Ok(Some(vec![0, 1])) }),
                never_called,
            )
            .await;
        assert_eq!(report.error_code.as_deref(), Some("invalid_ech_config"));

        let mut no_address = tester;
        no_address.target.ip_addresses.clear();
        let report = no_address.probe_ech_with(published, never_called).await;
        assert_eq!(report.error_code.as_deref(), Some("no_address"));
        assert_eq!(report.published_configs.len(), 1);
    }

    #[tokio::test]
    async fn the_https_record_is_looked_up_for_the_sni_name() {
        let tester = tester(443)
            .with_sni(Some("sni.example".to_string()))
            .with_dns_resolvers(vec!["192.0.2.53".to_string()]);
        let report = tester
            .probe_ech_with(
                |name, resolvers| {
                    Box::pin(async move {
                        assert_eq!(name, "sni.example");
                        assert_eq!(resolvers, ["192.0.2.53"]);
                        Ok(None)
                    })
                },
                never_called,
            )
            .await;
        assert_eq!(report.status, EchStatus::NotPublished);
    }

    #[tokio::test]
    async fn first_attempt_outcomes_map_to_statuses() {
        let tester = tester(443);
        let accepted = tester
            .probe_ech_with(published, |_, _, _| {
                Box::pin(async { EchAttempt::Accepted })
            })
            .await;
        assert_eq!(accepted.status, EchStatus::Accepted);
        assert_eq!(accepted.retry_configs, None);

        let failed = tester
            .probe_ech_with(published, |_, _, _| {
                Box::pin(async { EchAttempt::Failed("connect_failed") })
            })
            .await;
        assert_eq!(failed.status, EchStatus::Inconclusive);
        assert_eq!(failed.error_code.as_deref(), Some("connect_failed"));

        let rejected = tester
            .probe_ech_with(published, |_, _, _| {
                Box::pin(async {
                    EchAttempt::Rejected {
                        retry_configs: None,
                    }
                })
            })
            .await;
        assert_eq!(rejected.status, EchStatus::Rejected);
        assert_eq!(rejected.retry_configs, None);
    }

    /// Rejects the published config (ID 1) with retry config ID 2, then
    /// answers the retry with `outcome`.
    fn retry_then(list: &[u8], outcome: EchAttempt) -> EchAttemptFuture<'static> {
        let first = list == config_list(1, "public.example").as_slice();
        Box::pin(async move {
            if first {
                EchAttempt::Rejected {
                    retry_configs: Some(config_list(2, "retry.example")),
                }
            } else {
                outcome
            }
        })
    }

    #[tokio::test]
    async fn retry_configs_are_tried_once() {
        let tester = tester(443);
        let after_retry = tester
            .probe_ech_with(published, |_, _, list| {
                retry_then(list, EchAttempt::Accepted)
            })
            .await;
        assert_eq!(after_retry.status, EchStatus::AcceptedAfterRetry);
        let retry = after_retry.retry_configs.expect("retry configs reported");
        assert_eq!(retry[0].config_id, Some(2));
        assert_eq!(retry[0].public_name.as_deref(), Some("retry.example"));

        let rejected_again = tester
            .probe_ech_with(published, |_, _, list| {
                retry_then(
                    list,
                    EchAttempt::Rejected {
                        retry_configs: None,
                    },
                )
            })
            .await;
        assert_eq!(rejected_again.status, EchStatus::Rejected);
        assert!(rejected_again.retry_configs.is_some());

        let retry_failed = tester
            .probe_ech_with(published, |_, _, list| {
                retry_then(list, EchAttempt::Failed("handshake_timeout"))
            })
            .await;
        assert_eq!(retry_failed.status, EchStatus::Inconclusive);
        assert_eq!(
            retry_failed.error_code.as_deref(),
            Some("handshake_timeout")
        );

        let malformed_retry = tester
            .probe_ech_with(published, |_, _, _| {
                Box::pin(async {
                    EchAttempt::Rejected {
                        retry_configs: Some(vec![0, 9]),
                    }
                })
            })
            .await;
        assert_eq!(
            malformed_retry.error_code.as_deref(),
            Some("invalid_retry_configs")
        );
    }

    /// TLS 1.3 server without ECH support: it completes the outer handshake
    /// with its own certificate, so rustls reports the offer as rejected.
    async fn plain_tls13_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        crate::utils::insecure_tls::ensure_ring_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["public.example".to_string()])
            .expect("test certificate should be generated");
        let config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into()),
            )
            .expect("test server config should build");
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("test listener should bind");
        let addr = listener.local_addr().expect("listener address");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("test server should accept");
            // The client aborts with an ech_required alert; the error is expected.
            if let Err(error) = acceptor.accept(stream).await {
                tracing::debug!(error = %error, "test TLS server handshake ended");
            }
        });
        (addr, server)
    }

    #[tokio::test]
    async fn a_server_without_ech_rejects_the_offer() {
        let (addr, server) = plain_tls13_server().await;
        let tester = tester(addr.port());
        let attempt = tester
            .ech_handshake(addr, &config_list(1, "public.example"))
            .await;
        server.await.expect("test server should finish");
        assert_eq!(
            attempt,
            EchAttempt::Rejected {
                retry_configs: None
            }
        );
    }

    #[tokio::test]
    async fn the_production_handshake_reports_a_rejection_from_a_server_without_ech() {
        let (addr, server) = plain_tls13_server().await;
        let report = tester(addr.port())
            .probe_ech_with(published, ech_handshake_attempt)
            .await;
        server.await.expect("test server should finish");
        assert_eq!(report.status, EchStatus::Rejected);
        assert_eq!(report.published_configs.len(), 1);
        assert_eq!(report.retry_configs, None);
    }

    #[tokio::test]
    async fn a_handshake_without_an_ech_offer_reports_it_as_not_offered() {
        let (addr, server) = plain_tls13_server().await;
        let config = crate::utils::rustls_provider::test_config::client_builder()
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(
                crate::utils::insecure_tls::NoCertVerifier,
            ))
            .with_no_client_auth();
        let stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("test client should connect");
        let tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
            .connect(
                rustls::pki_types::ServerName::try_from("public.example").unwrap(),
                stream,
            )
            .await
            .expect("plain TLS 1.3 handshake should complete");
        let status = ech::negotiated_ech_status(tls);
        server.await.expect("test server should finish");
        assert_eq!(status, rustls::client::EchStatus::NotOffered);
        assert_eq!(
            ech::classify_handshake(Ok(status)),
            EchAttempt::Failed("ech_not_offered")
        );
    }

    #[tokio::test]
    async fn handshake_failures_are_reported_by_code() {
        let tester = tester(443);
        let unused = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
        assert_eq!(
            tester.ech_handshake(unused, &[]).await,
            EchAttempt::Failed("ech_config_unusable")
        );

        let mut bad_name = tester;
        bad_name.target.hostname = "bad name!".to_string();
        assert_eq!(
            bad_name
                .ech_handshake(unused, &config_list(1, "public.example"))
                .await,
            EchAttempt::Failed("invalid_server_name")
        );

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("test listener should bind");
        let closed = listener.local_addr().expect("listener address");
        drop(listener);
        let tester =
            self::tester(closed.port()).with_connect_timeout(std::time::Duration::from_secs(1));
        assert_eq!(
            tester
                .ech_handshake(closed, &config_list(1, "public.example"))
                .await,
            EchAttempt::Failed("connect_failed")
        );

        // A server that accepts TCP but never answers the ClientHello.
        let silent = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("test listener should bind");
        let silent_addr = silent.local_addr().expect("listener address");
        let hold = tokio::spawn(async move {
            let (_stream, _) = silent.accept().await.expect("silent server should accept");
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        });
        let tester = self::tester(silent_addr.port())
            .with_read_timeout(std::time::Duration::from_millis(200));
        assert_eq!(
            tester
                .ech_handshake(silent_addr, &config_list(1, "public.example"))
                .await,
            EchAttempt::Failed("handshake_timeout")
        );
        hold.abort();
    }

    #[tokio::test]
    async fn the_default_probe_reports_a_verdict() {
        // `.invalid` never resolves (RFC 6761), so the production lookup ends
        // the probe before any handshake.
        let mut tester = tester(443);
        tester.target.hostname = "ech-probe.invalid".to_string();
        let report = tester.probe_ech().await;
        assert!(matches!(
            report.status,
            EchStatus::NotPublished | EchStatus::Inconclusive
        ));
    }
}
