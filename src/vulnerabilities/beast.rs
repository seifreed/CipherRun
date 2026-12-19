// BEAST (Browser Exploit Against SSL/TLS) Vulnerability Test
// CVE-2011-3389
//
// BEAST exploits a weakness in CBC mode cipher suites in TLS 1.0 and earlier.
// It allows an attacker to decrypt HTTPS cookies by exploiting the predictable
// Initialization Vector (IV) in CBC mode.

use crate::Result;
use crate::constants::TLS_HANDSHAKE_TIMEOUT;
use crate::utils::network::Target;

mod result;

pub use result::BeastTestResult;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BeastProbeStatus {
    Supported,
    NotSupported,
    Inconclusive,
}

impl BeastProbeStatus {
    fn is_supported(self) -> bool {
        matches!(self, Self::Supported)
    }

    fn is_inconclusive(self) -> bool {
        matches!(self, Self::Inconclusive)
    }
}

fn classify_handshake_error(error: &str) -> BeastProbeStatus {
    let error = error.to_ascii_lowercase();
    if error.contains("unexpected eof")
        || error.contains("connection reset")
        || error.contains("reset by peer")
        || error.contains("connection refused")
        || error.contains("timed out")
        || error.contains("timeout")
        || error.contains("closed")
        || error.contains("no protocols available")
        || error.contains("shutdown while in init")
        || error.contains("errno=54")
    {
        BeastProbeStatus::Inconclusive
    } else {
        BeastProbeStatus::NotSupported
    }
}

#[cfg_attr(coverage_nightly, inline(never))]
fn with_ssl3_setup(
    result: std::result::Result<(), openssl::error::ErrorStack>,
    continue_probe: Box<dyn FnOnce() -> Result<BeastProbeStatus> + '_>,
) -> Result<BeastProbeStatus> {
    if result.is_err() {
        #[rustfmt::skip]
        tracing::debug!(event_name = "vulnerability.beast.ssl3_probe.unsupported", outcome = "inconclusive", reason = "openssl_protocol_configuration_failed", "OpenSSL cannot configure SSL 3.0 for the BEAST probe");
        Ok(BeastProbeStatus::Inconclusive)
    } else {
        continue_probe()
    }
}

fn classify_ssl3_handshake_error(error: &str) -> BeastProbeStatus {
    let error = error.to_ascii_lowercase();
    if error.contains("no protocols available") {
        BeastProbeStatus::Inconclusive
    } else if error.contains("ssl3") || error.contains("version") {
        BeastProbeStatus::NotSupported
    } else {
        classify_handshake_error(&error)
    }
}

#[cfg_attr(coverage_nightly, inline(never))]
fn classify_ssl3_handshake(result: std::result::Result<(), String>) -> BeastProbeStatus {
    match result {
        Ok(_) => BeastProbeStatus::Supported,
        Err(error) => {
            let outcome = classify_ssl3_handshake_error(&error);
            if outcome == BeastProbeStatus::NotSupported {
                #[rustfmt::skip]
                tracing::debug!(event_name = "vulnerability.beast.ssl3_probe.unsupported", outcome = "not_supported", "SSL 3.0 connection failed; protocol is likely unsupported");
            }
            outcome
        }
    }
}

/// BEAST vulnerability tester
pub struct BeastTester {
    target: Target,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_server_mode: bool,
    starttls_hostname: Option<String>,
}

impl BeastTester {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            starttls: None,
            starttls_server_mode: false,
            starttls_hostname: None,
        }
    }

    /// Configure STARTTLS negotiation before each BEAST probe.
    pub fn with_starttls(
        mut self,
        protocol: Option<crate::starttls::StarttlsProtocol>,
        hostname: Option<String>,
        server_mode: bool,
    ) -> Self {
        self.starttls = protocol;
        self.starttls_hostname = hostname;
        self.starttls_server_mode = server_mode;
        self
    }

    /// Connect, upgrading via STARTTLS first for plaintext-first services.
    async fn starttls_connect(
        &self,
        addr: std::net::SocketAddr,
        timeout: std::time::Duration,
    ) -> Result<tokio::net::TcpStream> {
        crate::utils::network::connect_with_starttls_target(
            addr,
            timeout,
            self.starttls,
            &self.target,
            self.starttls_hostname.as_deref(),
            self.starttls_server_mode,
        )
        .await
    }

    /// Test for BEAST vulnerability
    pub async fn test(&self) -> Result<BeastTestResult> {
        // BEAST affects TLS 1.0 and SSL 3.0 with CBC ciphers
        let tls10_cbc = self.test_tls10_cbc().await?;
        let ssl3_cbc = self.test_ssl3_cbc().await?;

        Ok(BeastTestResult::from_probe_statuses(tls10_cbc, ssl3_cbc))
    }

    /// Test for TLS 1.0 with CBC ciphers
    async fn test_tls10_cbc(&self) -> Result<BeastProbeStatus> {
        use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};

        let addr = self
            .target
            .socket_addrs()
            .first()
            .copied()
            .ok_or(crate::TlsError::NoSocketAddresses)?;

        // Try to connect with TLS 1.0 and CBC cipher
        let stream = match self.starttls_connect(addr, TLS_HANDSHAKE_TIMEOUT).await {
            Ok(s) => s,
            Err(_) => return Ok(BeastProbeStatus::Inconclusive),
        };

        let std_stream =
            crate::utils::network::into_blocking_std_stream(stream, TLS_HANDSHAKE_TIMEOUT)?;

        let (hostname, use_sni) =
            crate::utils::network::openssl_hostname_and_sni(&self.target.hostname, None);
        let task = crate::utils::task::spawn_blocking_with_current_span(move || {
            let mut builder = SslConnector::builder(SslMethod::tls())?;
            // Certificate validity is irrelevant to whether the server accepts a
            // TLS 1.0 CBC cipher; a verifying connector would false-negative on
            // bad-cert hosts by failing the handshake at cert validation.
            builder.set_verify(SslVerifyMode::NONE);
            builder.set_min_proto_version(Some(SslVersion::TLS1))?;
            builder.set_max_proto_version(Some(SslVersion::TLS1))?;

            // These legacy suites need OpenSSL's security level lowered for
            // this isolated vulnerability probe; otherwise modern defaults can
            // reject the client configuration before reaching the server.
            builder.set_cipher_list("AES128-SHA:AES256-SHA:DES-CBC3-SHA:@SECLEVEL=0")?;

            let connector = builder.build();
            match connector
                .configure()?
                .use_server_name_indication(use_sni)
                .connect(&hostname, std_stream)
            {
                Ok(_) => Ok(BeastProbeStatus::Supported),
                Err(e) => Ok(classify_handshake_error(&e.to_string())),
            }
        });
        crate::utils::task::await_blocking_task(task, "Spawn blocking failed").await
    }

    /// Test for SSL 3.0 with CBC ciphers
    /// Modern OpenSSL versions may not support SSL3, so we handle this gracefully
    async fn test_ssl3_cbc(&self) -> Result<BeastProbeStatus> {
        use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};

        let addr = self
            .target
            .socket_addrs()
            .first()
            .copied()
            .ok_or(crate::TlsError::NoSocketAddresses)?;

        let stream = match self.starttls_connect(addr, TLS_HANDSHAKE_TIMEOUT).await {
            Ok(s) => s,
            Err(_) => return Ok(BeastProbeStatus::Inconclusive),
        };

        let std_stream =
            crate::utils::network::into_blocking_std_stream(stream, TLS_HANDSHAKE_TIMEOUT)?;

        let (hostname, use_sni) =
            crate::utils::network::openssl_hostname_and_sni(&self.target.hostname, None);
        let task = crate::utils::task::spawn_blocking_with_current_span(move || {
            let mut builder = SslConnector::builder(SslMethod::tls())?;
            // Certificate validity is irrelevant to CBC cipher support over SSL 3.0;
            // without this a bad-cert host would false-negative.
            builder.set_verify(SslVerifyMode::NONE);

            // Try to set SSL 3.0 - this may fail on modern OpenSSL versions
            // that have SSL 3.0 disabled at compile time
            with_ssl3_setup(
                builder.set_min_proto_version(Some(SslVersion::SSL3)),
                Box::new(|| {
                    with_ssl3_setup(
                        builder.set_max_proto_version(Some(SslVersion::SSL3)),
                        Box::new(|| {
                            builder.set_cipher_list(
                                "AES128-SHA:AES256-SHA:DES-CBC3-SHA:@SECLEVEL=0",
                            )?;

                            let connector = builder.build();
                            Ok(classify_ssl3_handshake(
                                connector
                                    .configure()?
                                    .use_server_name_indication(use_sni)
                                    .connect(&hostname, std_stream)
                                    .map(|_| ())
                                    .map_err(|error| error.to_string()),
                            ))
                        }),
                    )
                }),
            )
        });
        crate::utils::task::await_blocking_task(task, "Spawn blocking failed").await
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::vulnerabilities::test_support::{localhost_target, spawn_dummy_server};

    fn tls10_cbc_acceptor() -> openssl::ssl::SslAcceptor {
        use openssl::asn1::Asn1Time;
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;
        use openssl::ssl::{SslAcceptor, SslMethod, SslVersion};
        use openssl::x509::{X509Builder, X509NameBuilder};

        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "localhost").unwrap();
        let name = name.build();
        let mut certificate = X509Builder::new().unwrap();
        certificate.set_version(2).unwrap();
        certificate
            .set_serial_number(
                &openssl::bn::BigNum::from_u32(1)
                    .unwrap()
                    .to_asn1_integer()
                    .unwrap(),
            )
            .unwrap();
        certificate.set_subject_name(&name).unwrap();
        certificate.set_issuer_name(&name).unwrap();
        certificate.set_pubkey(&key).unwrap();
        certificate
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        certificate
            .set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        certificate.sign(&key, MessageDigest::sha256()).unwrap();

        let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
        acceptor.set_private_key(&key).unwrap();
        acceptor.set_certificate(&certificate.build()).unwrap();
        acceptor.set_cipher_list("AES128-SHA:@SECLEVEL=0").unwrap();
        acceptor
            .set_min_proto_version(Some(SslVersion::TLS1))
            .unwrap();
        acceptor
            .set_max_proto_version(Some(SslVersion::TLS1))
            .unwrap();
        acceptor.build()
    }

    #[test]
    fn handshake_error_classification_covers_recoverable_network_failures() {
        for error in [
            "unexpected EOF",
            "connection reset",
            "reset by peer",
            "connection refused",
            "timed out",
            "timeout",
            "closed",
            "no protocols available",
            "shutdown while in init",
            "errno=54",
        ] {
            assert_eq!(
                classify_handshake_error(error),
                BeastProbeStatus::Inconclusive,
                "{error}"
            );
        }

        assert_eq!(
            classify_handshake_error("alert handshake failure"),
            BeastProbeStatus::NotSupported
        );
    }

    #[test]
    fn ssl3_handshake_errors_distinguish_local_protocol_limits_from_peer_failures() {
        for error in ["no protocols available", "unexpected EOF"] {
            assert_eq!(
                classify_ssl3_handshake_error(error),
                BeastProbeStatus::Inconclusive,
                "{error}"
            );
        }

        for error in ["SSL3 is disabled", "unsupported protocol version"] {
            assert_eq!(
                classify_ssl3_handshake_error(error),
                BeastProbeStatus::NotSupported,
                "{error}"
            );
        }
    }

    #[test]
    fn test_beast_result_creation() {
        let result = BeastTestResult::from_probe_statuses(
            BeastProbeStatus::Supported,
            BeastProbeStatus::NotSupported,
        );
        assert!(result.vulnerable);
        assert!(result.tls10_cbc_supported);
    }

    #[test]
    fn starttls_configuration_is_preserved_for_probe_connections() {
        let tester = BeastTester::new(localhost_target(443)).with_starttls(
            Some(crate::starttls::StarttlsProtocol::SMTP),
            Some("mail.example.test".to_string()),
            true,
        );

        assert_eq!(
            tester.starttls,
            Some(crate::starttls::StarttlsProtocol::SMTP)
        );
        assert_eq!(
            tester.starttls_hostname.as_deref(),
            Some("mail.example.test")
        );
        assert!(tester.starttls_server_mode);
    }

    #[tokio::test]
    async fn test_beast_inconclusive_on_dummy_server() {
        let addr = spawn_dummy_server(5).await;
        let target = localhost_target(addr.port());

        let tester = BeastTester::new(target);
        let result = tester.test().await.unwrap();
        assert!(!result.vulnerable);
        assert!(result.inconclusive);
        assert!(result.details.to_ascii_lowercase().contains("inconclusive"));
    }

    #[tokio::test]
    async fn test_beast_connection_refused_is_inconclusive() {
        let tester = BeastTester::new(localhost_target(1));

        let result = tester
            .test()
            .await
            .expect("connection failure should produce an inconclusive result");

        assert!(!result.vulnerable);
        assert!(result.inconclusive);
        assert!(!result.tls10_cbc_supported);
        assert!(!result.ssl3_cbc_supported);
    }

    #[tokio::test]
    async fn test_beast_detects_a_local_tls10_cbc_handshake() {
        use std::time::Duration;

        let acceptor = tls10_cbc_acceptor();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
                .await
                .expect("BEAST probe should connect")
                .expect("listener should accept the probe");
            let stream = socket.into_std().unwrap();
            stream.set_nonblocking(false).unwrap();
            let _ = acceptor.accept(stream);
        });

        let result = BeastTester::new(localhost_target(addr.port()))
            .test()
            .await
            .expect("TLS 1.0 CBC probing should complete");
        server.await.unwrap();

        assert!(result.tls10_cbc_supported, "{result:?}");
    }

    #[tokio::test]
    async fn ssl3_probe_does_not_claim_support_when_peer_closes_before_handshake() {
        use std::time::Duration;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
                .await
                .expect("SSL 3.0 probe should connect")
                .expect("listener should accept the SSL 3.0 probe");
            drop(stream);
        });

        let outcome = BeastTester::new(localhost_target(addr.port()))
            .test_ssl3_cbc()
            .await
            .expect("a peer that closes before TLS should produce a probe outcome");
        server.await.unwrap();

        assert_ne!(outcome, BeastProbeStatus::Supported);
    }

    #[test]
    fn test_beast_result_details_contains_tls() {
        let result = BeastTestResult::from_probe_statuses(
            BeastProbeStatus::Supported,
            BeastProbeStatus::NotSupported,
        );

        assert!(result.details.contains("TLS 1.0"));
    }

    #[test]
    fn test_beast_result_details_not_vulnerable_text() {
        let result = BeastTestResult::from_probe_statuses(
            BeastProbeStatus::NotSupported,
            BeastProbeStatus::NotSupported,
        );
        assert!(result.details.contains("Not vulnerable"));
        assert!(!result.vulnerable);
    }

    #[test]
    fn test_ssl3_setup_failure_is_inconclusive() {
        assert_eq!(
            with_ssl3_setup(
                Err(openssl::error::ErrorStack::get()),
                Box::new(|| { panic!("a failed SSL3 setup must not continue") })
            )
            .unwrap(),
            BeastProbeStatus::Inconclusive
        );
    }
}

#[cfg(test)]
mod production_coverage_tests {
    use super::*;
    use crate::vulnerabilities::test_support::{localhost_target, spawn_dummy_server};

    #[tokio::test]
    async fn ssl3_probe_runs_setup_and_classifies_a_local_peer_close() {
        let addr = spawn_dummy_server(1).await;
        let outcome = BeastTester::new(localhost_target(addr.port()))
            .test_ssl3_cbc()
            .await
            .expect("SSL 3.0 probe should classify a local peer close");

        assert_ne!(outcome, BeastProbeStatus::Supported);
    }

    #[test]
    fn ssl3_configuration_and_handshake_outcomes_are_classified() {
        assert_eq!(
            with_ssl3_setup(Ok(()), Box::new(|| Ok(BeastProbeStatus::Supported))).unwrap(),
            BeastProbeStatus::Supported
        );
        assert_eq!(
            with_ssl3_setup(
                Err(openssl::error::ErrorStack::get()),
                Box::new(|| { panic!("a failed SSL3 setup must not continue") })
            )
            .unwrap(),
            BeastProbeStatus::Inconclusive
        );

        assert_eq!(classify_ssl3_handshake(Ok(())), BeastProbeStatus::Supported);
        assert_eq!(
            classify_ssl3_handshake(Err("unsupported SSL3 version".to_string())),
            BeastProbeStatus::NotSupported
        );
        assert_eq!(
            classify_ssl3_handshake(Err("unexpected EOF".to_string())),
            BeastProbeStatus::Inconclusive
        );
    }
}
