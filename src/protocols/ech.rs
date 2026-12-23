//! Encrypted ClientHello (ECH): configuration discovery from the target's
//! HTTPS record, the ECH-enabled TLS connector, and the verdict model of the
//! `--ech` probe (RFC 9849).

mod config;

use crate::Result;
use crate::error::TlsError;
use crate::utils::insecure_tls::NoCertVerifier;
#[cfg(test)]
pub(crate) use config::config_list as config_list_fixture;
pub use config::{EchCipherSuite, EchConfigInfo, parse_config_list};
use hickory_resolver::proto::rr::{RData, Record, RecordType};
use rustls::client::{EchConfig, EchMode};
use rustls::pki_types::EchConfigListBytes;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio_rustls::TlsConnector;

/// What the server did with an ECH offer built from its published config.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EchStatus {
    /// The server decrypted the inner ClientHello with the published config.
    Accepted,
    /// The server rejected the published config but accepted the
    /// `retry_configs` it sent back (RFC 9849 §6.1.6): the DNS record is stale.
    AcceptedAfterRetry,
    /// The server completed the outer handshake without decrypting the inner
    /// ClientHello, and sent no `retry_configs` that it then accepted.
    Rejected,
    /// The HTTPS record carries no `ech` parameter (or there is no HTTPS record).
    NotPublished,
    /// The probe could not reach a decision (DNS, network or handshake failure).
    Inconclusive,
}

impl EchStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Accepted => "Accepted",
            Self::AcceptedAfterRetry => "Accepted after retry (stale DNS config)",
            Self::Rejected => "Rejected",
            Self::NotPublished => "Not published",
            Self::Inconclusive => "Inconclusive",
        }
    }

    /// Lower is worse; used to keep the weakest backend of a multi-IP scan.
    fn rank(self) -> u8 {
        match self {
            Self::Rejected => 0,
            Self::AcceptedAfterRetry => 1,
            Self::Accepted => 2,
            Self::NotPublished => 3,
            Self::Inconclusive => 4,
        }
    }
}

/// Result of the `--ech` probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EchReport {
    pub status: EchStatus,
    /// Configurations the HTTPS record published (empty when none).
    #[serde(default)]
    pub published_configs: Vec<EchConfigInfo>,
    /// `retry_configs` the server sent when it rejected ECH; `None` when it
    /// sent none.
    #[serde(default)]
    pub retry_configs: Option<Vec<EchConfigInfo>>,
    /// Why the probe was inconclusive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

impl EchReport {
    pub fn new(status: EchStatus, published_configs: Vec<EchConfigInfo>) -> Self {
        Self {
            status,
            published_configs,
            retry_configs: None,
            error_code: None,
        }
    }

    pub fn inconclusive(published_configs: Vec<EchConfigInfo>, error_code: &str) -> Self {
        Self {
            error_code: Some(error_code.to_string()),
            ..Self::new(EchStatus::Inconclusive, published_configs)
        }
    }

    /// The weaker of two backends' reports (a rejection beats an acceptance,
    /// any decision beats an inconclusive probe); ties keep `self`.
    pub fn worst(self, other: Self) -> Self {
        if other.status.rank() < self.status.rank() {
            other
        } else {
            self
        }
    }
}

/// Outcome of one ECH handshake attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EchAttempt {
    Accepted,
    /// The server rejected ECH; carries its encoded `retry_configs` list.
    Rejected {
        retry_configs: Option<Vec<u8>>,
    },
    Failed(&'static str),
}

/// Classify a finished ECH handshake: `Ok` carries rustls' ECH status of the
/// established connection. rustls ends a rejected handshake with an
/// `ech_required` alert and returns the server's `retry_configs` in the error.
pub(crate) fn classify_handshake(result: std::io::Result<rustls::client::EchStatus>) -> EchAttempt {
    use rustls::internal::msgs::codec::Codec;
    match result {
        Ok(rustls::client::EchStatus::Accepted) => EchAttempt::Accepted,
        Ok(_) => EchAttempt::Failed("ech_not_offered"),
        Err(error) => match error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        {
            Some(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::ServerRejectedEncryptedClientHello(retry_configs),
            )) => EchAttempt::Rejected {
                retry_configs: retry_configs
                    .as_ref()
                    .filter(|configs| !configs.is_empty())
                    .map(|configs| configs.get_encoding()),
            },
            _ => EchAttempt::Failed("handshake_failed"),
        },
    }
}

/// What became of the ECH offer on a completed handshake.
pub(crate) fn negotiated_ech_status(
    tls: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
) -> rustls::client::EchStatus {
    tls.get_ref().1.ech_status()
}

/// Owner name of the HTTPS record for `host` on `port`: the host itself on
/// 443, else `_<port>._https.<host>` (RFC 9460 §9.1, port-prefix naming of
/// RFC 9460 §2.3), which is what browsers look up for a non-default port.
pub fn https_record_name(host: &str, port: u16) -> String {
    if port == 443 {
        host.to_string()
    } else {
        format!("_{port}._https.{host}")
    }
}

/// The `ECHConfigList` the target's HTTPS record publishes; `None` when it
/// has no HTTPS record or the record has no `ech` parameter. The record is
/// asked of `resolvers` (`--resolvers`) when given, like every other lookup
/// of the scan, else of the system resolver.
pub async fn published_config_list(
    hostname: &str,
    resolvers: &[String],
) -> Result<Option<Vec<u8>>> {
    let resolver = if resolvers.is_empty() {
        crate::utils::network::build_system_resolver()?
    } else {
        crate::utils::custom_resolvers::CustomResolver::new(resolvers.to_vec())?.build_resolver()?
    };
    published_config_list_with_resolver(hostname, &resolver).await
}

async fn published_config_list_with_resolver(
    hostname: &str,
    resolver: &hickory_resolver::TokioResolver,
) -> Result<Option<Vec<u8>>> {
    match resolver.lookup(hostname, RecordType::HTTPS).await {
        Ok(lookup) => Ok(config_list_from_records(lookup.answers())),
        Err(error) if error.is_no_records_found() => Ok(None),
        Err(error) => Err(TlsError::Other(format!("ECH HTTPS lookup failed: {error}"))),
    }
}

fn config_list_from_records(records: &[Record]) -> Option<Vec<u8>> {
    records.iter().find_map(|record| {
        let RData::HTTPS(https) = &record.data else {
            return None;
        };
        https.svc_params.iter().find_map(|(_, value)| match value {
            hickory_resolver::proto::rr::rdata::svcb::SvcParamValue::EchConfigList(ech) => {
                Some(ech.0.clone())
            }
            _ => None,
        })
    })
}

/// A TLS connector that offers ECH with `config_list`. Fails when rustls
/// finds no configuration it supports in the list.
pub(crate) fn connector(config_list: &[u8]) -> Result<TlsConnector> {
    let config = EchConfig::new(
        EchConfigListBytes::from(config_list.to_vec()),
        rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
    )
    .map_err(|error| TlsError::Other(format!("invalid ECH configuration: {error}")))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(TlsConnector::from(Arc::new(client_config_with_ech(
        config, provider,
    )?)))
}

fn client_config_with_ech(
    config: EchConfig,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<rustls::ClientConfig> {
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_ech(EchMode::Enable(config))
        .map_err(|error| TlsError::Other(format!("ECH config setup failed: {error}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
        .with_no_client_auth())
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {

    #[test]
    fn https_record_name_prefixes_non_default_ports() {
        assert_eq!(https_record_name("ech.example", 443), "ech.example");
        assert_eq!(
            https_record_name("ech.example", 8443),
            "_8443._https.ech.example"
        );
    }
    use super::*;
    use hickory_resolver::proto::op::{Message, ResponseCode};
    use hickory_resolver::proto::rr::rdata::svcb::{EchConfigList, SvcParamKey, SvcParamValue};
    use hickory_resolver::proto::rr::rdata::{HTTPS, SVCB};
    use hickory_resolver::proto::rr::{Name, RData, Record};
    use hickory_resolver::{TokioResolver, config::*, net::runtime::TokioRuntimeProvider};
    use rustls::internal::msgs::codec::Codec;
    use rustls::internal::msgs::handshake::EchConfigPayload;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::net::UdpSocket;

    fn https_record(params: Vec<(SvcParamKey, SvcParamValue)>) -> Record {
        Record::from_rdata(
            Name::root(),
            60,
            RData::HTTPS(HTTPS(SVCB::new(1, Name::root(), params))),
        )
    }

    fn ech_param(list: Vec<u8>) -> (SvcParamKey, SvcParamValue) {
        (
            SvcParamKey::EchConfigList,
            SvcParamValue::EchConfigList(EchConfigList(list)),
        )
    }

    /// Loopback DNS server answering one query with `answer` (or `rcode`).
    async fn dns_server_answering(
        answer: Option<Record>,
        rcode: ResponseCode,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("loopback DNS socket should bind");
        let port = socket.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let mut request = [0; 2048];
            let (len, peer) = socket.recv_from(&mut request).await.unwrap();
            let query = Message::from_vec(&request[..len]).unwrap();
            let mut response = Message::response(query.metadata.id, query.metadata.op_code);
            response.metadata.response_code = rcode;
            response.add_queries(query.queries.iter().cloned());
            if let Some(answer) = answer {
                response.add_answer(answer);
            }
            socket
                .send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        });
        (port, server)
    }

    /// A resolver asking only a [`dns_server_answering`] server.
    async fn resolver_answering(
        answer: Option<Record>,
        rcode: ResponseCode,
    ) -> (TokioResolver, tokio::task::JoinHandle<()>) {
        let (port, server) = dns_server_answering(answer, rcode).await;
        let mut udp = ConnectionConfig::udp();
        udp.port = port;
        let config = ResolverConfig::from_parts(
            None,
            Vec::new(),
            vec![NameServerConfig::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                false,
                vec![udp],
            )],
        );
        let mut builder =
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
        builder.options_mut().attempts = 1;
        builder.options_mut().timeout = std::time::Duration::from_secs(2);
        (
            builder.build().expect("loopback DNS resolver should build"),
            server,
        )
    }

    #[tokio::test]
    async fn resolver_https_answer_returns_the_published_list() {
        let list = config::config_list(1, "public.example");
        let answer = Record::from_rdata(
            Name::from_ascii("ech.example").unwrap(),
            60,
            RData::HTTPS(HTTPS(SVCB::new(
                1,
                Name::root(),
                vec![ech_param(list.clone())],
            ))),
        );
        let (resolver, server) = resolver_answering(Some(answer), ResponseCode::NoError).await;
        let published = published_config_list_with_resolver("ech.example", &resolver)
            .await
            .expect("HTTPS answer should resolve");
        server.await.expect("loopback DNS server should respond");
        assert_eq!(published, Some(list));
    }

    #[tokio::test]
    async fn the_record_is_asked_of_the_given_resolvers() {
        let list = config::config_list(1, "public.example");
        let answer = Record::from_rdata(
            Name::from_ascii("ech.example").unwrap(),
            60,
            RData::HTTPS(HTTPS(SVCB::new(
                1,
                Name::root(),
                vec![ech_param(list.clone())],
            ))),
        );
        let (port, server) = dns_server_answering(Some(answer), ResponseCode::NoError).await;
        let published = published_config_list("ech.example", &[format!("127.0.0.1:{port}")])
            .await
            .expect("the --resolvers server should answer");
        server.await.expect("loopback DNS server should respond");
        assert_eq!(published, Some(list));

        let error = published_config_list("ech.example", &["not-an-ip".to_string()])
            .await
            .expect_err("an invalid --resolvers entry is an error");
        assert!(error.to_string().contains("not-an-ip"));
    }

    #[tokio::test]
    async fn a_name_without_https_records_is_not_published() {
        let (resolver, server) = resolver_answering(None, ResponseCode::NXDomain).await;
        let published = published_config_list_with_resolver("none.example", &resolver)
            .await
            .expect("NXDOMAIN means no HTTPS record");
        server.await.expect("loopback DNS server should respond");
        assert_eq!(published, None);
    }

    #[tokio::test]
    async fn a_failing_resolver_is_an_error() {
        let (resolver, server) = resolver_answering(None, ResponseCode::Refused).await;
        let error = published_config_list_with_resolver("refused.example", &resolver)
            .await
            .expect_err("REFUSED is a lookup failure");
        server.await.expect("loopback DNS server should respond");
        assert!(error.to_string().contains("ECH HTTPS lookup failed"));
    }

    #[tokio::test]
    async fn invalid_hostname_is_reported_as_a_lookup_error() {
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            published_config_list("\0", &[]),
        )
        .await
        .expect("invalid DNS name should fail without waiting on the network");
        assert!(result.is_err());
    }

    #[test]
    fn records_without_ech_configuration_return_none() {
        let record = https_record(vec![(SvcParamKey::Port, SvcParamValue::Port(443))]);
        assert_eq!(config_list_from_records(&[record]), None);
        assert_eq!(config_list_from_records(&[]), None);
        let address = Record::from_rdata(
            Name::root(),
            60,
            RData::A(hickory_resolver::proto::rr::rdata::A(Ipv4Addr::LOCALHOST)),
        );
        assert_eq!(config_list_from_records(&[address]), None);
    }

    #[test]
    fn connector_needs_a_supported_configuration() {
        assert!(connector(&config::config_list(1, "public.example")).is_ok());
        let error = connector(&[]).err().expect("empty list is invalid");
        assert!(error.to_string().contains("invalid ECH configuration"));
    }

    #[test]
    fn unsupported_tls_provider_returns_ech_setup_error() {
        let config = EchConfig::new(
            EchConfigListBytes::from(config::config_list(1, "public.example")),
            rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
        )
        .expect("ECH configuration should parse");
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.cipher_suites.clear();
        let error = client_config_with_ech(config, Arc::new(provider))
            .expect_err("provider without TLS 1.3 must reject ECH setup");
        assert!(error.to_string().contains("ECH config setup failed"));
    }

    fn rejected(retry_configs: Option<Vec<EchConfigPayload>>) -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::ServerRejectedEncryptedClientHello(retry_configs),
            ),
        )
    }

    #[test]
    fn handshake_results_map_to_attempts() {
        assert_eq!(
            classify_handshake(Ok(rustls::client::EchStatus::Accepted)),
            EchAttempt::Accepted
        );
        assert_eq!(
            classify_handshake(Ok(rustls::client::EchStatus::NotOffered)),
            EchAttempt::Failed("ech_not_offered")
        );
        assert_eq!(
            classify_handshake(Err(std::io::Error::other("reset"))),
            EchAttempt::Failed("handshake_failed")
        );
        assert_eq!(
            classify_handshake(Err(rejected(None))),
            EchAttempt::Rejected {
                retry_configs: None
            }
        );
        assert_eq!(
            classify_handshake(Err(rejected(Some(Vec::new())))),
            EchAttempt::Rejected {
                retry_configs: None
            }
        );
        let list = config::config_list(9, "retry.example");
        let payloads = Vec::<EchConfigPayload>::read_bytes(&list).expect("valid list");
        assert_eq!(
            classify_handshake(Err(rejected(Some(payloads)))),
            EchAttempt::Rejected {
                retry_configs: Some(list)
            }
        );
    }

    #[test]
    fn status_labels_and_worst_of_two_backends() {
        for status in [
            EchStatus::Accepted,
            EchStatus::AcceptedAfterRetry,
            EchStatus::Rejected,
            EchStatus::NotPublished,
            EchStatus::Inconclusive,
        ] {
            assert!(!status.label().is_empty());
        }
        let accepted = EchReport::new(EchStatus::Accepted, Vec::new());
        let rejected = EchReport::new(EchStatus::Rejected, Vec::new());
        let inconclusive = EchReport::inconclusive(Vec::new(), "connect_failed");
        assert_eq!(accepted.clone().worst(rejected.clone()), rejected);
        assert_eq!(rejected.clone().worst(accepted.clone()), rejected);
        assert_eq!(inconclusive.clone().worst(accepted.clone()), accepted);
        assert_eq!(
            EchReport::new(EchStatus::NotPublished, Vec::new())
                .worst(EchReport::new(EchStatus::AcceptedAfterRetry, Vec::new()))
                .status,
            EchStatus::AcceptedAfterRetry
        );
        assert_eq!(inconclusive.error_code.as_deref(), Some("connect_failed"));
    }
}
