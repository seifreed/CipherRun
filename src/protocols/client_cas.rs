// Client CAs List - Extract acceptable CAs for client authentication

mod model;
mod openssl_probe;
mod parser;

pub use model::{ClientAuthMode, ClientCA, ClientCAsResult};

use crate::Result;
use crate::utils::network::Target;
use std::collections::HashSet;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

const MAX_CLIENT_CA_HANDSHAKE_BYTES: usize = 32 * 1024;

/// DHE-DSS suites, offered next to the broad RSA/ECDSA probe list so a server
/// with a DSA certificate also answers the TLS 1.2 ClientHello.
const DSS_PROBE_CIPHERS: &[u16] = &[0x00a2, 0x00a3, 0x0040, 0x006a, 0x0032, 0x0038, 0x0013];

/// What a probe learned about the server's certificate request.
enum CertificateRequestScan {
    /// The server sent a CertificateRequest listing these CAs.
    Requested(Vec<ClientCA>),
    /// Same, with the CA names still DER-encoded (OpenSSL path), and whether
    /// the server then refused the handshake without a certificate (`None`:
    /// the handshake failed in a way that does not tell).
    RequestedDer {
        names: std::result::Result<Vec<Vec<u8>>, openssl::error::ErrorStack>,
        refused_without_certificate: Option<bool>,
    },
    /// The handshake went past the point a CertificateRequest would appear.
    NotRequested,
    /// The probe stopped before either was known.
    Incomplete,
}

/// Record why the client CA probe gave no answer; the result is inconclusive.
fn log_client_ca_probe_failure(
    stage: &'static str,
    error: &crate::TlsError,
) -> Option<CertificateRequestScan> {
    #[rustfmt::skip]
    tracing::debug!(event_name = "client_cas.probe.failed", stage, error_code = error.observability_code(), "Client CA probe could not read the server's CertificateRequest");
    None
}

/// testssl.sh's client authentication verdict: `none` without a
/// CertificateRequest, `required` when a handshake without a certificate is
/// refused, `optional` when it completes; `None` when that is unknown.
fn client_auth_mode(requested: bool, refused: Option<bool>) -> Option<ClientAuthMode> {
    match (requested, refused) {
        (false, _) => Some(ClientAuthMode::None),
        (true, Some(true)) => Some(ClientAuthMode::Required),
        (true, Some(false)) => Some(ClientAuthMode::Optional),
        (true, None) => None,
    }
}

fn append_unique_client_cas(
    cas: &mut Vec<ClientCA>,
    seen_dns: &mut HashSet<String>,
    request_cas: Vec<ClientCA>,
) {
    for ca in request_cas {
        if seen_dns.insert(ca.distinguished_name.clone()) {
            cas.push(ca);
        }
    }
}

pub struct ClientCAsTester {
    target: Target,
    sni_hostname: Option<String>,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_hostname: Option<String>,
    starttls_server_mode: bool,
}

impl ClientCAsTester {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            sni_hostname: None,
            starttls: None,
            starttls_hostname: None,
            starttls_server_mode: false,
        }
    }

    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni_hostname = sni;
        self
    }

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

    pub async fn enumerate_client_cas(&self) -> Result<ClientCAsResult> {
        self.enumerate_client_cas_with_timeouts(
            Duration::from_secs(10),
            Duration::from_secs(10),
            Duration::from_secs(2),
        )
        .await
    }

    async fn enumerate_client_cas_with_timeouts(
        &self,
        connect_timeout: Duration,
        overall_read_timeout: Duration,
        read_timeout: Duration,
    ) -> Result<ClientCAsResult> {
        let inconclusive = || ClientCAsResult {
            cas: Vec::new(),
            requires_client_auth: false,
            inconclusive: true,
            client_auth: None,
        };
        let Ok(addr) = crate::utils::target_addrs::first_socket_addr(&self.target) else {
            return Ok(inconclusive());
        };
        let Some(raw_scan) = self
            .read_certificate_request(addr, connect_timeout, overall_read_timeout, read_timeout)
            .await
        else {
            return Ok(inconclusive());
        };
        let scan = match raw_scan {
            CertificateRequestScan::Incomplete => {
                self.openssl_certificate_request(addr, connect_timeout, overall_read_timeout)
                    .await?
            }
            scan => scan,
        };
        let (requires_client_auth, request_cas, refused) = match scan {
            // The raw probe stops at the CertificateRequest: a handshake
            // without a certificate tells whether the server insists on one.
            CertificateRequestScan::Requested(cas) => {
                let refused = self
                    .openssl_refusal(addr, connect_timeout, overall_read_timeout)
                    .await?;
                (true, cas, refused)
            }
            CertificateRequestScan::RequestedDer {
                names,
                refused_without_certificate,
            } => (
                true,
                self.client_cas_from_der(names)?,
                refused_without_certificate,
            ),
            CertificateRequestScan::NotRequested => (false, Vec::new(), Some(false)),
            CertificateRequestScan::Incomplete => return Ok(inconclusive()),
        };

        let mut cas = Vec::new();
        append_unique_client_cas(&mut cas, &mut HashSet::new(), request_cas);

        Ok(ClientCAsResult {
            requires_client_auth,
            cas,
            inconclusive: false,
            client_auth: client_auth_mode(requires_client_auth, refused),
        })
    }

    /// Whether a handshake without a client certificate is refused, from an
    /// OpenSSL handshake on a new connection; `None` when it did not tell.
    async fn openssl_refusal(
        &self,
        addr: std::net::SocketAddr,
        connect_timeout: Duration,
        io_timeout: Duration,
    ) -> Result<Option<bool>> {
        Ok(
            match self
                .openssl_certificate_request(addr, connect_timeout, io_timeout)
                .await?
            {
                CertificateRequestScan::RequestedDer {
                    refused_without_certificate,
                    ..
                } => refused_without_certificate,
                _ => None,
            },
        )
    }

    fn client_cas_from_der(
        &self,
        names: std::result::Result<Vec<Vec<u8>>, openssl::error::ErrorStack>,
    ) -> Result<Vec<ClientCA>> {
        names?
            .iter()
            .map(|der| self.client_ca_from_der(der))
            .collect()
    }

    /// Fallback for servers the raw TLS 1.2 probe cannot read (TLS 1.3-only,
    /// or answering with an alert): an OpenSSL handshake on a new connection.
    async fn openssl_certificate_request(
        &self,
        addr: std::net::SocketAddr,
        connect_timeout: Duration,
        io_timeout: Duration,
    ) -> Result<CertificateRequestScan> {
        let Some(stream) = self.connect(addr, connect_timeout).await else {
            return Ok(CertificateRequestScan::Incomplete);
        };
        let sni = self.probe_sni();
        tokio::task::spawn_blocking(move || {
            openssl_probe::probe_certificate_request(stream, sni.as_deref(), io_timeout)
        })
        .await?
    }

    fn probe_sni(&self) -> Option<String> {
        crate::utils::network::sni_hostname_for_target(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        )
    }

    async fn connect(
        &self,
        addr: std::net::SocketAddr,
        connect_timeout: Duration,
    ) -> Option<tokio::net::TcpStream> {
        let starttls_hostname = self
            .starttls_hostname
            .clone()
            .unwrap_or_else(|| self.target.hostname.clone());
        let connected = if let Some(starttls) = self.starttls {
            crate::utils::network::connect_with_starttls(
                addr,
                connect_timeout,
                Some(starttls),
                &starttls_hostname,
                self.starttls_server_mode,
            )
            .await
        } else {
            crate::utils::network::connect_with_timeout(addr, connect_timeout, None).await
        };
        match connected {
            Ok(stream) => Some(stream),
            Err(error) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "client_cas.probe.connect_failed", error_code = error.observability_code(), "Client CA probe could not connect");
                None
            }
        }
    }

    /// The server's CertificateRequest CA list (`Some(None)` when it sends
    /// none), or `None` when the probe could not read the server's flight.
    async fn read_certificate_request(
        &self,
        addr: std::net::SocketAddr,
        connect_timeout: Duration,
        overall_read_timeout: Duration,
        read_timeout: Duration,
    ) -> Option<CertificateRequestScan> {
        let sni_hostname = self.probe_sni();
        let mut stream = self.connect(addr, connect_timeout).await?;

        let mut builder =
            crate::protocols::handshake::ClientHelloBuilder::new(crate::protocols::Protocol::TLS12);
        builder.add_ciphers(crate::protocols::handshake::BROAD_PROBE_CIPHERS);
        builder.add_ciphers(DSS_PROBE_CIPHERS);
        let client_hello = match builder.build_with_defaults(sni_hostname.as_deref()) {
            Ok(hello) => hello,
            Err(error) => return log_client_ca_probe_failure("client_hello", &error),
        };

        let data = match timeout(overall_read_timeout, async {
            stream.write_all(&client_hello).await?;
            self.read_tls_handshake_bytes(&mut stream, read_timeout)
                .await
        })
        .await
        {
            Ok(Ok(data)) => data,
            Ok(Err(error)) => return log_client_ca_probe_failure("read", &error),
            Err(_) => {
                let error = crate::TlsError::Timeout {
                    duration: Some(overall_read_timeout),
                };
                return log_client_ca_probe_failure("read", &error);
            }
        };

        match self.scan_certificate_request(&data) {
            Ok(request) => Some(request),
            Err(error) => log_client_ca_probe_failure("parse", &error),
        }
    }

    async fn read_tls_handshake_bytes<S>(
        &self,
        stream: &mut S,
        read_timeout: Duration,
    ) -> Result<Vec<u8>>
    where
        S: AsyncRead + Unpin,
    {
        let mut response = Vec::new();
        let mut chunk = vec![0u8; 4096];

        loop {
            match timeout(read_timeout, stream.read(&mut chunk)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    // `AsyncRead::read` guarantees that `n` does not exceed the
                    // supplied buffer length.
                    let read_bytes = &chunk[..n];
                    if response
                        .len()
                        .checked_add(read_bytes.len())
                        .is_none_or(|len| len > MAX_CLIENT_CA_HANDSHAKE_BYTES)
                    {
                        return Err(crate::TlsError::ParseError {
                            message: "TLS handshake response exceeded maximum size".to_string(),
                        });
                    }
                    response.extend_from_slice(read_bytes);
                    if self
                        .scan_certificate_request(&response)
                        .is_ok_and(|scan| !matches!(scan, CertificateRequestScan::Incomplete))
                    {
                        break;
                    }
                }
                Ok(Err(err)) => return Err(err.into()),
                Err(_) => break,
            }
        }

        Ok(response)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod coverage_tests {
    use super::*;

    #[test]
    fn client_ca_aggregation_keeps_unique_names_and_discards_duplicates() {
        let ca = |distinguished_name: &str| ClientCA {
            distinguished_name: distinguished_name.to_string(),
            organization: None,
            common_name: None,
        };
        let mut cas = Vec::new();
        let mut seen_dns = HashSet::new();

        append_unique_client_cas(
            &mut cas,
            &mut seen_dns,
            vec![ca("first"), ca("first"), ca("second")],
        );

        assert_eq!(
            cas.iter()
                .map(|ca| ca.distinguished_name.as_str())
                .collect::<Vec<_>>(),
            ["first", "second"]
        );
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn build_dn(cn: &str, org: &str) -> Vec<u8> {
        let mut dn = Vec::new();

        dn.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03, 0x0c]);
        dn.push(cn.len() as u8);
        dn.extend_from_slice(cn.as_bytes());

        dn.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c]);
        dn.push(org.len() as u8);
        dn.extend_from_slice(org.as_bytes());

        dn
    }

    fn build_raw_dn(cn_bytes: &[u8], org_bytes: &[u8]) -> Vec<u8> {
        let mut dn = Vec::new();

        dn.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03, 0x0c]);
        dn.push(cn_bytes.len() as u8);
        dn.extend_from_slice(cn_bytes);

        dn.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c]);
        dn.push(org_bytes.len() as u8);
        dn.extend_from_slice(org_bytes);

        dn
    }

    fn push_der_len(out: &mut Vec<u8>, len: usize) {
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.extend_from_slice(&[0x81, len as u8]);
        } else {
            out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
        }
    }

    fn build_raw_dn_der(cn_bytes: &[u8], org_bytes: &[u8]) -> Vec<u8> {
        let mut dn = Vec::new();

        dn.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03, 0x0c]);
        push_der_len(&mut dn, cn_bytes.len());
        dn.extend_from_slice(cn_bytes);

        dn.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c]);
        push_der_len(&mut dn, org_bytes.len());
        dn.extend_from_slice(org_bytes);

        dn
    }

    #[test]
    fn test_starttls_configuration_is_stored() {
        let target = Target::with_ips(
            "example.com".to_string(),
            443,
            vec![std::net::IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap();

        let tester = ClientCAsTester::new(target)
            .with_starttls(
                Some(crate::starttls::StarttlsProtocol::XMPP),
                Some("xmpp.example.com".to_string()),
            )
            .with_starttls_server_mode(true);

        assert_eq!(
            tester.starttls,
            Some(crate::starttls::StarttlsProtocol::XMPP)
        );
        assert_eq!(
            tester.starttls_hostname.as_deref(),
            Some("xmpp.example.com")
        );
        assert!(tester.starttls_server_mode);
    }

    #[tokio::test]
    async fn test_empty_target_addresses_are_inconclusive_without_connecting() {
        let tester = ClientCAsTester::new(Target {
            hostname: "example.test".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        });

        let result = tester
            .enumerate_client_cas()
            .await
            .expect("empty target addresses should be an inconclusive result");

        assert!(result.inconclusive);
        assert!(!result.requires_client_auth);
        assert!(result.cas.is_empty());
    }

    #[tokio::test]
    async fn test_starttls_connection_failure_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener
            .local_addr()
            .expect("test listener address should exist");
        drop(listener);

        let target = Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("test target should be valid");
        let result = ClientCAsTester::new(target)
            .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP), None)
            .enumerate_client_cas()
            .await
            .expect("a STARTTLS connection failure should be inconclusive");

        assert!(result.inconclusive);
        assert!(!result.requires_client_auth);
        assert!(result.cas.is_empty());
    }

    #[tokio::test]
    async fn test_starttls_sends_client_hello_and_rejects_malformed_tls_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener
            .local_addr()
            .expect("test listener address should exist");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("SMTP client should connect");
            socket
                .write_all(b"220 mail.example.test ESMTP ready\r\n")
                .await
                .expect("SMTP greeting should be sent");

            let mut command = [0; 256];
            let _ = socket
                .read(&mut command)
                .await
                .expect("SMTP EHLO should be received");
            socket
                .write_all(b"250-mail.example.test\r\n250 STARTTLS\r\n")
                .await
                .expect("SMTP capabilities should be sent");

            let _ = socket
                .read(&mut command)
                .await
                .expect("SMTP STARTTLS command should be received");
            socket
                .write_all(b"220 Ready to start TLS\r\n")
                .await
                .expect("SMTP STARTTLS response should be sent");

            let mut client_hello = [0; 512];
            let read = socket
                .read(&mut client_hello)
                .await
                .expect("TLS ClientHello should be received");
            assert!(read > 0, "client should send a TLS ClientHello");
            socket
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x01, 0x00])
                .await
                .expect("malformed TLS response should be sent");
        });

        let target = Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("test target should be valid");
        let result = ClientCAsTester::new(target)
            .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP), None)
            .enumerate_client_cas()
            .await
            .expect("a malformed TLS response should yield an inconclusive result");
        server.await.expect("mock SMTP server should finish");

        assert!(result.inconclusive);
        assert!(!result.requires_client_auth);
        assert!(result.cas.is_empty());
    }

    #[tokio::test]
    async fn test_starttls_extracts_certificate_authorities_from_server_request() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener
            .local_addr()
            .expect("test listener address should exist");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("SMTP client should connect");
            socket
                .write_all(b"220 mail.example.test ESMTP ready\r\n")
                .await
                .expect("SMTP greeting should be sent");

            let mut command = [0; 256];
            let _ = socket
                .read(&mut command)
                .await
                .expect("SMTP EHLO should be received");
            socket
                .write_all(b"250-mail.example.test\r\n250 STARTTLS\r\n")
                .await
                .expect("SMTP capabilities should be sent");
            let _ = socket
                .read(&mut command)
                .await
                .expect("SMTP STARTTLS command should be received");
            socket
                .write_all(b"220 Ready to start TLS\r\n")
                .await
                .expect("SMTP STARTTLS response should be sent");

            let mut client_hello = [0; 512];
            let read = socket
                .read(&mut client_hello)
                .await
                .expect("TLS ClientHello should be received");
            assert!(read > 0, "client should send a TLS ClientHello");

            let mut distinguished_names = build_dn("Example CA", "Example Org");
            distinguished_names.extend_from_slice(&build_dn("Example CA", "Example Org"));
            let request = build_certificate_request(&distinguished_names);
            let mut record = vec![0x16, 0x03, 0x03];
            record.extend_from_slice(&(request.len() as u16).to_be_bytes());
            record.extend_from_slice(&request);
            socket
                .write_all(&record)
                .await
                .expect("CertificateRequest record should be sent");
        });

        let target = Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("test target should be valid");
        let result = ClientCAsTester::new(target)
            .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP), None)
            .enumerate_client_cas()
            .await
            .expect("a valid CertificateRequest should be parsed");
        server.await.expect("mock SMTP server should finish");

        assert!(result.requires_client_auth);
        assert!(!result.inconclusive);
        assert_eq!(result.cas.len(), 1);
        assert_eq!(result.cas[0].common_name.as_deref(), Some("Example CA"));
        assert_eq!(result.cas[0].organization.as_deref(), Some("Example Org"));
    }

    #[tokio::test]
    async fn test_oversized_sni_makes_client_ca_probe_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener
            .local_addr()
            .expect("test listener address should exist");
        let server = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let target = Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("test target should be valid");

        let result = ClientCAsTester::new(target)
            .with_sni(Some("x".repeat(usize::from(u16::MAX) + 1)))
            .enumerate_client_cas()
            .await
            .expect("an unencodable SNI hostname should not fail enumeration");
        server.await.expect("mock listener task should finish");

        assert!(result.inconclusive);
        assert!(!result.requires_client_auth);
        assert!(result.cas.is_empty());
    }

    #[tokio::test]
    async fn test_client_ca_handshake_reader_stops_on_timeout() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test target should be valid"),
        );
        // Use a real loopback socket so this exercises the production reader type.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("listener address");
        let (accepted, connected) =
            tokio::join!(listener.accept(), tokio::net::TcpStream::connect(addr));
        let (_silent_peer, _) = accepted.expect("connection should be accepted");
        let mut reader = connected.expect("loopback connect should succeed");

        let response = tester
            .read_tls_handshake_bytes(&mut reader, Duration::from_millis(10))
            .await
            .expect("a read timeout should end the response collection cleanly");

        assert!(response.is_empty());
    }

    #[tokio::test]
    async fn test_client_ca_overall_read_timeout_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener
            .local_addr()
            .expect("test listener address should exist");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("client should connect");
            let mut client_hello = [0; 512];
            let read = socket
                .read(&mut client_hello)
                .await
                .expect("ClientHello should arrive");
            assert!(read > 0, "client should send a ClientHello before reading");
            std::future::pending::<()>().await;
        });
        let target = Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("test target should be valid");
        let tester = ClientCAsTester::new(target);

        let result = tester
            .enumerate_client_cas_with_timeouts(
                Duration::from_secs(1),
                Duration::from_millis(10),
                Duration::from_secs(1),
            )
            .await
            .expect("an overall response timeout should be an inconclusive result");
        server.abort();

        assert!(result.inconclusive);
        assert!(!result.requires_client_auth);
        assert!(result.cas.is_empty());
    }

    fn build_certificate_request(dn: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(0);
        body.extend_from_slice(&[0x00, 0x00]);

        let ca_list_len = dn.len() as u16 + 2;
        body.extend_from_slice(&ca_list_len.to_be_bytes());
        body.extend_from_slice(&(dn.len() as u16).to_be_bytes());
        body.extend_from_slice(dn);

        let body_len = body.len() as u32;
        let mut handshake = vec![
            13,
            ((body_len >> 16) & 0xff) as u8,
            ((body_len >> 8) & 0xff) as u8,
            (body_len & 0xff) as u8,
        ];
        handshake.extend_from_slice(&body);
        handshake
    }

    #[test]
    fn test_extract_dn_fields() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );

        let dn = build_dn("Example CN", "Example Org");
        let (cn, org) = tester
            .extract_dn_fields(&dn)
            .expect("DN fields should parse");
        assert_eq!(cn.as_deref(), Some("Example CN"));
        assert_eq!(org.as_deref(), Some("Example Org"));
    }

    #[test]
    fn test_extract_dn_fields_escapes_control_characters() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );

        let dn = build_dn("CA\u{1b}[2J", "Org\u{1b}]0;title\u{7}");
        let (cn, org) = tester
            .extract_dn_fields(&dn)
            .expect("DN fields should parse");
        assert_eq!(cn.as_deref(), Some("CA\\1B[2J"));
        assert_eq!(org.as_deref(), Some("Org\\1B]0;title\\07"));
    }

    #[test]
    fn test_extract_dn_fields_reads_der_long_form_lengths() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );

        let cn = "A".repeat(130);
        let dn = build_raw_dn_der(cn.as_bytes(), b"Example Org");
        let (parsed_cn, parsed_org) = tester
            .extract_dn_fields(&dn)
            .expect("DN fields should parse");

        assert_eq!(parsed_cn.as_deref(), Some(cn.as_str()));
        assert_eq!(parsed_org.as_deref(), Some("Example Org"));
    }

    #[test]
    fn test_extract_dn_fields_reads_final_minimal_attribute() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );

        let mut dn = vec![0x30];
        dn.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c]);
        dn.push(1);
        dn.push(b'Z');

        let (_, org) = tester
            .extract_dn_fields(&dn)
            .expect("DN fields should parse");

        assert_eq!(org.as_deref(), Some("Z"));
    }

    #[test]
    fn test_parse_ca_list() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );

        let dn = build_dn("CN1", "ORG1");
        let handshake = build_certificate_request(&dn);

        let cas = tester
            .parse_ca_list(&handshake, true)
            .expect("test assertion should succeed");
        assert_eq!(cas.len(), 1);
        assert_eq!(cas[0].common_name.as_deref(), Some("CN1"));
        assert_eq!(cas[0].organization.as_deref(), Some("ORG1"));
    }

    #[test]
    fn test_parse_ca_list_reads_tls10_requests_without_signature_algorithms() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );
        let dn = build_dn("CN1", "ORG1");
        // certificate_types (one: rsa_sign), then the CA list directly.
        let mut body = vec![1, 1];
        body.extend_from_slice(&((dn.len() + 2) as u16).to_be_bytes());
        body.extend_from_slice(&(dn.len() as u16).to_be_bytes());
        body.extend_from_slice(&dn);
        let mut request = vec![13, 0];
        request.extend_from_slice(&(body.len() as u16).to_be_bytes());
        request.extend_from_slice(&body);

        let cas = tester
            .parse_ca_list(&request, false)
            .expect("TLS 1.0 request");
        assert_eq!(cas.len(), 1);
        assert_eq!(cas[0].common_name.as_deref(), Some("CN1"));
        assert!(tester.parse_ca_list(&request[..6], false).is_err());
    }

    #[test]
    fn test_parse_ca_list_accepts_empty_certificate_authority_list() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );
        let request = [13, 0, 0, 5, 0, 0, 0, 0, 0];

        let cas = tester
            .parse_ca_list(&request, true)
            .expect("an empty but well-formed CA list is valid");

        assert!(cas.is_empty());
    }

    #[test]
    fn test_extract_dn_fields_empty() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );

        let (cn, org) = tester
            .extract_dn_fields(&[])
            .expect("empty DN should parse");
        assert!(cn.is_none());
        assert!(org.is_none());
    }

    #[test]
    fn test_extract_dn_fields_rejects_invalid_utf8() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );

        let dn = build_raw_dn(&[0xff], b"Example Org");
        let err = tester
            .extract_dn_fields(&dn)
            .expect_err("invalid DN UTF-8 should fail");
        assert!(
            err.to_string()
                .contains("Invalid certificate request DN UTF-8")
        );
    }

    #[test]
    fn test_extract_dn_fields_rejects_truncated_value() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );

        let dn = vec![0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x05, b'A'];
        let err = tester
            .extract_dn_fields(&dn)
            .expect_err("truncated DN value should fail");
        assert!(
            err.to_string()
                .contains("CertificateRequest DN value truncated")
        );
    }

    #[test]
    fn test_extract_dn_fields_rejects_indefinite_and_truncated_der_lengths() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );

        let indefinite = [0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x80];
        assert!(tester.extract_dn_fields(&indefinite).is_err());

        let truncated_long_form = [0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x82, 0x01];
        assert!(tester.extract_dn_fields(&truncated_long_form).is_err());
    }

    #[test]
    fn test_extract_dn_fields_rejects_der_lengths_larger_than_usize() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );
        let mut dn = vec![0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x89, 0x01];
        dn.extend_from_slice(&[0; 8]);

        let error = tester
            .extract_dn_fields(&dn)
            .expect_err("DER lengths larger than usize should be rejected");

        assert!(
            error
                .to_string()
                .contains("CertificateRequest DN value length overflow")
        );
    }

    #[test]
    fn test_parse_certificate_request() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );

        let dn = build_dn("CN2", "ORG2");
        let handshake = build_certificate_request(&dn);

        let record_len = handshake.len() as u16;
        let mut record = vec![0x16, 0x03, 0x03];
        record.extend_from_slice(&record_len.to_be_bytes());
        record.extend_from_slice(&handshake);

        let cas = tester.parse_certificate_request(&record);
        assert_eq!(cas.len(), 1);
        assert_eq!(cas[0].common_name.as_deref(), Some("CN2"));
    }

    #[test]
    fn test_parse_certificate_request_after_other_handshake_messages() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );

        let dn = build_dn("CN3", "ORG3");

        let server_hello = vec![2, 0, 0, 0];
        let cert_request = build_certificate_request(&dn);

        let first_record_len = server_hello.len() as u16;
        let mut first_record = vec![0x16, 0x03, 0x03];
        first_record.extend_from_slice(&first_record_len.to_be_bytes());
        first_record.extend_from_slice(&server_hello);

        let second_record_len = cert_request.len() as u16;
        let mut second_record = vec![0x16, 0x03, 0x03];
        second_record.extend_from_slice(&second_record_len.to_be_bytes());
        second_record.extend_from_slice(&cert_request);

        let mut combined = first_record;
        combined.extend_from_slice(&second_record);

        let cas = tester.parse_certificate_request(&combined);
        assert_eq!(cas.len(), 1);
        assert_eq!(cas[0].common_name.as_deref(), Some("CN3"));
        assert_eq!(cas[0].organization.as_deref(), Some("ORG3"));
    }

    #[test]
    fn test_find_certificate_request_reassembles_handshake_across_records() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );
        let handshake = build_certificate_request(&build_dn("split", "records"));
        let split = 2;
        let mut records = Vec::new();
        for fragment in [&handshake[..split], &handshake[split..]] {
            records.extend_from_slice(&[0x16, 0x03, 0x03]);
            records.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
            records.extend_from_slice(fragment);
        }

        let cas = tester
            .find_certificate_request(&records)
            .expect("fragmented handshake should parse")
            .expect("CertificateRequest should be found");

        assert_eq!(cas.len(), 1);
        assert_eq!(cas[0].common_name.as_deref(), Some("split"));
    }

    #[test]
    fn test_parse_ca_list_too_short() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );

        let err = tester
            .parse_ca_list(&[13, 0, 0, 0], true)
            .expect_err("short CertificateRequest should fail");
        assert!(err.to_string().contains("CertificateRequest too short"));
    }

    #[test]
    fn test_parse_ca_list_rejects_oversized_certificate_types_length() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );

        let malformed = vec![
            13, 0, 0, 6, // CertificateRequest handshake header
            6, // certificate_types length claims six bytes
            0, // only one certificate type byte is present
            0, 0, // signature algorithms length
            0, 0, // padding to satisfy the minimum length check
        ];

        let err = tester
            .parse_ca_list(&malformed, true)
            .expect_err("oversized certificate_types length should fail");
        assert!(
            err.to_string()
                .contains("CertificateRequest certificate types length exceeds message")
        );
    }

    #[test]
    fn test_parse_ca_list_rejects_trailing_bytes_in_ca_list() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );

        let dn = build_dn("CN4", "ORG4");
        let mut body = Vec::new();
        body.push(0);
        body.extend_from_slice(&[0x00, 0x00]);
        let ca_list_len = (dn.len() + 3) as u16;
        body.extend_from_slice(&ca_list_len.to_be_bytes());
        body.extend_from_slice(&(dn.len() as u16).to_be_bytes());
        body.extend_from_slice(&dn);
        body.push(0xff);

        let body_len = body.len() as u32;
        let mut handshake = vec![
            13,
            ((body_len >> 16) & 0xff) as u8,
            ((body_len >> 8) & 0xff) as u8,
            (body_len & 0xff) as u8,
        ];
        handshake.extend_from_slice(&body);

        let err = tester
            .parse_ca_list(&handshake, true)
            .expect_err("trailing bytes in CA list should fail");
        assert!(
            err.to_string()
                .contains("CertificateRequest CA list contains trailing bytes")
        );
    }

    #[test]
    fn test_parse_ca_list_rejects_trailing_bytes_after_ca_list() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );

        let dn = build_dn("CN5", "ORG5");
        let mut handshake = build_certificate_request(&dn);
        handshake.push(0xff);
        let body_len = handshake.len() - 4;
        handshake[1] = ((body_len >> 16) & 0xff) as u8;
        handshake[2] = ((body_len >> 8) & 0xff) as u8;
        handshake[3] = (body_len & 0xff) as u8;

        let err = tester
            .parse_ca_list(&handshake, true)
            .expect_err("trailing bytes after CA list should fail");
        assert!(
            err.to_string()
                .contains("CertificateRequest contains trailing bytes after CA list")
        );
    }

    #[test]
    fn test_parse_certificate_request_skips_non_handshake() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );

        let record = vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00];
        let cas = tester.parse_certificate_request(&record);
        assert!(cas.is_empty());
    }

    #[test]
    fn test_find_certificate_request_rejects_truncated_non_handshake_record() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );

        let record = vec![0x15, 0x03, 0x03, 0x00, 0x20, 0x01];
        let err = tester
            .find_certificate_request(&record)
            .expect_err("truncated non-handshake record should fail");
        assert!(
            err.to_string()
                .contains("TLS record length exceeds available data")
        );
    }

    #[test]
    fn test_find_certificate_request_rejects_truncated_record_header() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );

        let record = vec![0x16, 0x03, 0x03, 0x00];
        let err = tester
            .find_certificate_request(&record)
            .expect_err("truncated TLS record header should fail");
        assert!(err.to_string().contains("TLS record header truncated"));
    }

    #[test]
    fn test_find_certificate_request_rejects_truncated_handshake_header() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );

        let record = vec![0x16, 0x03, 0x03, 0x00, 0x03, 13, 0, 0];
        let err = tester
            .find_certificate_request(&record)
            .expect_err("truncated handshake header should fail");
        assert!(
            err.to_string()
                .contains("Handshake message header truncated")
        );
    }

    #[test]
    fn test_client_ca_parser_rejects_oversized_handshake_and_extension_lengths() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );

        let handshake = [1, 0, 0, 5];
        let mut record = vec![0x16, 0x03, 0x03, 0, handshake.len() as u8];
        record.extend_from_slice(&handshake);
        let error = tester
            .find_certificate_request(&record)
            .expect_err("oversized handshake message should fail");
        assert!(
            error
                .to_string()
                .contains("Handshake message length exceeds available data")
        );

        let oversized_signature_algorithms = [13, 0, 0, 5, 0, 0, 10, 0, 0];
        let error = tester
            .parse_ca_list(&oversized_signature_algorithms, true)
            .expect_err("oversized signature algorithm length should fail");
        assert!(
            error
                .to_string()
                .contains("signature algorithms length exceeds message")
        );

        let truncated_signature_algorithms = [13, 0, 0, 5, 4, 0, 0, 0, 0];
        let error = tester
            .parse_ca_list(&truncated_signature_algorithms, true)
            .expect_err("truncated signature algorithm length should fail");
        assert!(
            error
                .to_string()
                .contains("truncated before signature algorithms")
        );

        let truncated_ca_list_length = [13, 0, 0, 5, 1, 1, 0, 0, 0];
        let error = tester
            .parse_ca_list(&truncated_ca_list_length, true)
            .expect_err("missing CA list length should fail");
        assert!(error.to_string().contains("truncated before CA list"));
    }

    #[test]
    fn test_parse_ca_list_empty_returns_none() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );

        let err = tester
            .parse_ca_list(&[], true)
            .expect_err("empty CertificateRequest should fail");
        assert!(err.to_string().contains("CertificateRequest too short"));
    }

    #[test]
    fn test_find_certificate_request_rejects_malformed_ca_list() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );

        let malformed = vec![13, 0, 0, 6, 1, 1, 0, 0, 4, 0];
        let record_len = malformed.len() as u16;
        let mut record = vec![0x16, 0x03, 0x03];
        record.extend_from_slice(&record_len.to_be_bytes());
        record.extend_from_slice(&malformed);

        let err = tester
            .find_certificate_request(&record)
            .expect_err("malformed CertificateRequest should fail");
        assert!(err.to_string().contains("CA list length exceeds message"));
    }

    #[test]
    fn test_find_certificate_request_rejects_truncated_ca_entry() {
        let tester = ClientCAsTester::new(
            Target::with_ips(
                "example.test".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid IP")],
            )
            .expect("test assertion should succeed"),
        );

        let handshake = vec![
            13, 0, 0, 11, // CertificateRequest handshake header
            1, 1, // certificate_types length + type
            0, 2, 0x04, 0x01, // signature algorithms length + one algorithm
            0, 3, // CA list length
            0, 2, 0x30, // truncated CA distinguished name (claims 2 bytes, provides 1)
        ];
        let record_len = handshake.len() as u16;
        let mut record = vec![0x16, 0x03, 0x03];
        record.extend_from_slice(&record_len.to_be_bytes());
        record.extend_from_slice(&handshake);

        let err = tester
            .find_certificate_request(&record)
            .expect_err("truncated CA entry should fail");
        assert!(
            err.to_string()
                .contains("distinguished name length exceeds list")
        );
    }

    #[tokio::test]
    async fn test_enumerate_client_cas_closed_target_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        drop(listener);

        let target = Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![
                addr.ip(),
                "::1".parse().expect("IPv6 loopback should parse"),
            ],
        )
        .expect("target should build");
        let tester = ClientCAsTester::new(target);

        let result = tester
            .enumerate_client_cas()
            .await
            .expect("client CA probe should return result");

        assert!(result.inconclusive);
        assert!(!result.requires_client_auth);
        assert!(result.cas.is_empty());
    }

    #[tokio::test]
    async fn test_closed_starttls_target_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        drop(listener);

        let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
            .expect("target should build");
        let tester = ClientCAsTester::new(target).with_starttls(
            Some(crate::starttls::StarttlsProtocol::XMPP),
            Some("xmpp.example.test".to_string()),
        );

        let result = tester
            .enumerate_client_cas()
            .await
            .expect("failed STARTTLS negotiation should return a result");

        assert!(result.inconclusive);
        assert!(!result.requires_client_auth);
        assert!(result.cas.is_empty());
    }

    #[tokio::test]
    async fn test_enumerate_client_cas_truncated_response_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket
                    .write_all(&[0x16, 0x03, 0x03, 0x00, 0x20, 0x02])
                    .await;
            }
        });

        let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
            .expect("target should build");
        let tester = ClientCAsTester::new(target);

        let result = tester
            .enumerate_client_cas()
            .await
            .expect("client CA probe should return result");

        assert!(result.inconclusive);
        assert!(!result.requires_client_auth);
    }

    #[derive(Clone)]
    struct LogBuffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// Runs the client CA probe against a loopback server that reads the
    /// ClientHello and then misbehaves as `server` decides, and returns the
    /// `client_cas.probe.failed` event it logged.
    async fn failed_probe_event<F, Fut>(server: F) -> serde_json::Value
    where
        F: FnOnce(tokio::net::TcpStream) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send,
    {
        use tracing::instrument::WithSubscriber;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                // Read the ClientHello first so the client's write completes.
                let mut hello = [0u8; 4096];
                let _ = socket.read(&mut hello).await;
                server(socket).await;
            }
        });
        let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
            .expect("target should build");
        let logs = LogBuffer(std::sync::Arc::new(std::sync::Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(logs.clone())
            .finish();

        let result = ClientCAsTester::new(target)
            .enumerate_client_cas()
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .expect("client CA probe should return result");

        assert!(result.inconclusive);
        let output = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        let event = output
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|event| event["fields"]["event_name"] == "client_cas.probe.failed")
            .expect("the failed probe should be logged");
        assert_eq!(event["level"], "DEBUG");
        assert!(event["fields"]["error_code"].is_string(), "{event}");
        assert!(!event.to_string().contains("localhost"), "{event}");
        event
    }

    #[tokio::test]
    async fn test_truncated_server_flight_logs_the_parse_stage() {
        let event = failed_probe_event(|mut socket| async move {
            // A record header announcing 32 bytes, then a clean close before
            // the record body arrives.
            let _ = socket
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x20, 0x02])
                .await;
        })
        .await;
        assert_eq!(event["fields"]["stage"], "parse");
    }

    #[tokio::test]
    async fn test_reset_connection_logs_the_read_stage() {
        let event = failed_probe_event(|socket| async move {
            // SO_LINGER 0 turns the close into a reset, so the read fails.
            socket2::SockRef::from(&socket)
                .set_linger(Some(std::time::Duration::ZERO))
                .expect("linger should be settable");
            drop(socket);
        })
        .await;
        assert_eq!(event["fields"]["stage"], "read");
    }

    #[tokio::test]
    async fn test_read_tls_handshake_bytes_rejects_oversized_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("listener address");
        tokio::spawn(async move {
            let (mut server, _) = listener
                .accept()
                .await
                .expect("connection should be accepted");
            let _ = server
                .write_all(&vec![0x16; MAX_CLIENT_CA_HANDSHAKE_BYTES + 1])
                .await;
        });
        let mut client = tokio::net::TcpStream::connect(addr)
            .await
            .expect("loopback connect should succeed");

        let tester = ClientCAsTester::new(
            Target::with_ips(
                "localhost".to_string(),
                443,
                vec!["127.0.0.1".parse().expect("valid loopback")],
            )
            .expect("target should build"),
        );
        let err = tester
            .read_tls_handshake_bytes(&mut client, Duration::from_secs(1))
            .await
            .expect_err("oversized response must fail");

        assert!(err.to_string().contains("exceeded maximum size"));
    }

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        push_der_len(&mut out, content.len());
        out.extend_from_slice(content);
        out
    }

    fn attribute(oid: &[u8], tag: u8, value: &[u8]) -> Vec<u8> {
        der(0x30, &[der(0x06, oid), der(tag, value)].concat())
    }

    #[test]
    fn certificate_request_names_are_rendered_rfc4514_style() {
        let mut builder = openssl::x509::X509NameBuilder::new().unwrap();
        builder.append_entry_by_text("C", "US").unwrap();
        builder.append_entry_by_text("O", "Example").unwrap();
        builder.append_entry_by_text("CN", "Example CA").unwrap();
        let name = builder.build().to_der().unwrap();
        assert_eq!(
            parser::distinguished_name_string(&name),
            "CN=Example CA,O=Example,C=US"
        );

        // A multi-valued RDN joins with "+", unknown types are dotted OIDs and
        // non-string values are "#" plus their DER in hex.
        let email = attribute(
            &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01],
            0x16,
            b"ca@example.com",
        );
        let bmp_cn = attribute(&[0x55, 0x04, 0x03], 0x1e, &[0x00, 0x41]);
        let dc = attribute(
            &[0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19],
            0x16,
            b"example",
        );
        let name = der(
            0x30,
            &[der(0x31, &dc), der(0x31, &[email, bmp_cn].concat())].concat(),
        );
        assert_eq!(
            parser::distinguished_name_string(&name),
            "1.2.840.113549.1.9.1=ca@example.com+CN=#1e020041,DC=example"
        );
    }

    #[test]
    fn rfc4514_special_characters_are_escaped() {
        let value = " #a,b+c\"d\\e;f<g>h\0 ";
        let name = der(
            0x30,
            &der(
                0x31,
                &attribute(&[0x55, 0x04, 0x0a], 0x0c, value.as_bytes()),
            ),
        );
        assert_eq!(
            parser::distinguished_name_string(&name),
            "O=\\ #a\\,b\\+c\\\"d\\\\e\\;f\\<g\\>h\\00\\ "
        );
        let hash = der(
            0x30,
            &der(0x31, &attribute(&[0x55, 0x04, 0x0a], 0x0c, b"#x")),
        );
        assert_eq!(parser::distinguished_name_string(&hash), "O=\\#x");
        let terminal = der(
            0x30,
            &der(
                0x31,
                &attribute(&[0x55, 0x04, 0x03], 0x0c, "CA\u{1b}[2J\u{9b}".as_bytes()),
            ),
        );
        assert_eq!(
            parser::distinguished_name_string(&terminal),
            "CN=CA\\1B[2J\\C2\\9B"
        );
    }

    #[test]
    fn undecodable_names_fall_back_to_hex_with_a_warning() {
        use std::io::{Read, Seek};
        let file = std::sync::Arc::new(tempfile::tempfile().unwrap());
        let subscriber = tracing_subscriber::fmt()
            .with_writer(file.clone())
            .with_ansi(false)
            .finish();
        let (garbage, trailing) = crate::test_tracing::with_subscriber(subscriber, || {
            let name = der(0x30, &[]);
            (
                parser::distinguished_name_string(&build_dn("A", "B")),
                parser::distinguished_name_string(&[name, vec![0x00]].concat()),
            )
        });
        assert_eq!(garbage, hex::encode(build_dn("A", "B")));
        assert_eq!(trailing, "300000");
        let mut logs = String::new();
        let mut reader: &std::fs::File = &file;
        reader.rewind().unwrap();
        reader.read_to_string(&mut logs).unwrap();
        assert!(logs.contains("client_cas.dn.undecodable"));
        assert!(logs.contains("1 trailing bytes"));
    }
}
