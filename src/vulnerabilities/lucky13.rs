// Lucky13 Vulnerability Test
// CVE-2013-0169
//
// Lucky13 is a timing attack against CBC mode ciphers in TLS.
// It exploits timing differences in MAC verification to recover plaintext.

use crate::Result;
use crate::protocols::Protocol;
use crate::utils::network::Target;
use crate::vulnerabilities::cipher_probe::{CipherProbeOptions, CipherProbeStatus};

mod result;

pub use result::Lucky13TestResult;

/// Lucky13 vulnerability tester
pub struct Lucky13Tester {
    target: Target,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_server_mode: bool,
    starttls_hostname: Option<String>,
    /// SNI override (`--sni-name`); `None` derives it from the target hostname.
    sni_hostname: Option<String>,
    /// Versions the protocol scan found refused; an unanswered probe in
    /// one of them is a refusal.
    refused_protocols: Vec<Protocol>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CbcCipherSupportStatus {
    Supported,
    NotSupported,
    Inconclusive,
}

impl Lucky13Tester {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            starttls: None,
            starttls_server_mode: false,
            starttls_hostname: None,
            sni_hostname: None,
            refused_protocols: Vec::new(),
        }
    }

    /// The versions the protocol scan found conclusively refused.
    pub fn with_refused_protocols(mut self, refused: Vec<Protocol>) -> Self {
        self.refused_protocols = refused;
        self
    }

    /// Configure STARTTLS negotiation before the Lucky13 probe.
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

    /// Send `sni` (from `--sni-name`) instead of the target hostname as SNI.
    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni_hostname = sni;
        self
    }

    fn probe_addr(&self) -> Result<std::net::SocketAddr> {
        crate::utils::target_addrs::first_socket_addr(&self.target)
    }

    /// Assess Lucky13 exposure.
    ///
    /// Lucky13 (CVE-2013-0169) is a timing side-channel in the MAC verification
    /// of TLS CBC-mode cipher suites. Definitive remote confirmation would
    /// require measuring nanosecond MAC-processing differences across the
    /// network, where jitter is orders of magnitude larger than the signal — so
    /// no remote scanner (this one included) can reliably confirm the oracle.
    /// The deterministic, defensible assessment is therefore based on the
    /// presence of CBC cipher suites: their absence rules Lucky13 out, while
    /// their presence places the server in the vulnerable cipher class with the
    /// constant-time-MAC mitigation status unverifiable from outside.
    pub async fn test(&self) -> Result<Lucky13TestResult> {
        let cbc_status = self.test_cbc_ciphers().await?;

        Ok(Lucky13TestResult::from_cbc_status(cbc_status))
    }

    /// Test if CBC ciphers are supported, by wire ID (see
    /// `cipher_probe::CBC_SUITES`): an OpenSSL handshake cannot offer 3DES and
    /// reported 3DES-only servers as having no CBC suites.
    async fn test_cbc_ciphers(&self) -> Result<CbcCipherSupportStatus> {
        // Preserve the explicit error for targets without probe addresses.
        self.probe_addr()?;
        let status = crate::vulnerabilities::cipher_probe::probe_any_suite(
            &self.target,
            crate::vulnerabilities::cipher_probe::CBC_SUITES,
            // SSL 3.0 CBC is in the class too (AlFardan and Paterson, "Lucky
            // Thirteen", §1), and an SSL 3.0-only server answers TLS hellos
            // with an SSL 3.0 ServerHello, so it is probed on its own.
            &[
                Protocol::TLS12,
                Protocol::TLS11,
                Protocol::TLS10,
                Protocol::SSLv3,
            ],
            CipherProbeOptions {
                starttls: self.starttls,
                sni_override: self.sni_hostname.as_deref(),
                starttls_hostname: self.starttls_hostname.as_deref(),
                starttls_server_mode: self.starttls_server_mode,
                refused_protocols: &self.refused_protocols,
            },
        )
        .await;
        Ok(match status {
            CipherProbeStatus::Supported => CbcCipherSupportStatus::Supported,
            CipherProbeStatus::NotSupported => CbcCipherSupportStatus::NotSupported,
            CipherProbeStatus::Inconclusive => CbcCipherSupportStatus::Inconclusive,
        })
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::vulnerabilities::test_support::localhost_target;

    #[tokio::test]
    async fn an_unanswered_cbc_probe_in_a_refused_protocol_is_a_refusal() {
        // Regression: a TLS 1.2-only server that closes TLS 1.0/1.1 hellos
        // left Lucky13 inconclusive under -U although the protocol scan had
        // found both versions refused (testssl.sh: not vulnerable).
        let addr = crate::vulnerabilities::test_support::spawn_legacy_version_closer().await;
        let target = localhost_target(addr.port());
        let unknown = Lucky13Tester::new(target.clone()).test().await.unwrap();
        assert!(unknown.inconclusive, "{unknown:?}");
        let refused = Lucky13Tester::new(target)
            .with_refused_protocols(vec![Protocol::TLS11, Protocol::TLS10, Protocol::SSLv3])
            .test()
            .await
            .unwrap();
        assert!(
            !refused.vulnerable && !refused.inconclusive && !refused.partially_vulnerable,
            "{refused:?}"
        );
    }

    #[tokio::test]
    async fn test_lucky13_detects_triple_des_only_server_by_wire_id() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // A 3DES-only server: the vendored OpenSSL cannot offer 3DES, so an
        // OpenSSL handshake reported "no CBC suites". Answer the raw probe's
        // ClientHello only if it offers TLS_RSA_WITH_3DES_EDE_CBC_SHA.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            // The CBC list spans two hellos; refuse the one without 3DES.
            let mut socket = loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut header = [0u8; 5];
                socket.read_exact(&mut header).await.unwrap();
                let mut body = vec![0u8; usize::from(u16::from_be_bytes([header[3], header[4]]))];
                socket.read_exact(&mut body).await.unwrap();
                let session_id_end = 39 + usize::from(body[38]);
                let suites_len = usize::from(u16::from_be_bytes([
                    body[session_id_end],
                    body[session_id_end + 1],
                ]));
                let suites = &body[session_id_end + 2..session_id_end + 2 + suites_len];
                if suites.chunks(2).any(|pair| pair == [0x00, 0x0a]) {
                    break socket;
                }
                let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
                socket.write_all(&alert).await.unwrap();
            };
            let mut server_hello = vec![0x02, 0x00, 0x00, 0x26, 0x03, 0x03];
            server_hello.extend_from_slice(&[0x11; 32]);
            server_hello.extend_from_slice(&[0x00, 0x00, 0x0a, 0x00]);
            let mut record = vec![0x16, 0x03, 0x03, 0x00, 0x2a];
            record.extend_from_slice(&server_hello);
            socket.write_all(&record).await.unwrap();
        });

        let result = Lucky13Tester::new(localhost_target(port))
            .test()
            .await
            .unwrap();
        server.await.unwrap();

        assert!(result.cbc_supported, "{result:?}");
        assert!(!result.inconclusive, "{result:?}");
    }

    /// SSL 3.0 CBC suites are in the Lucky13 class; an SSL 3.0-only server
    /// answers TLS hellos with an SSL 3.0 ServerHello, so only an SSL 3.0
    /// probe finds them.
    #[tokio::test]
    async fn test_lucky13_detects_ssl3_only_cbc_server() {
        let addr = crate::vulnerabilities::test_support::spawn_ssl3_only_server(&[0x002f]).await;
        let result = Lucky13Tester::new(localhost_target(addr.port()))
            .with_refused_protocols(vec![Protocol::TLS12, Protocol::TLS11, Protocol::TLS10])
            .test()
            .await
            .unwrap();

        assert!(result.cbc_supported, "{result:?}");
        assert!(!result.inconclusive, "{result:?}");
    }

    #[test]
    fn test_builder_configures_starttls_and_probes_the_first_address() {
        let target = Target::with_ips(
            "localhost".to_string(),
            25,
            vec![
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                "127.0.0.2".parse().expect("test IP should parse"),
            ],
        )
        .expect("loopback target should be valid");
        let tester = Lucky13Tester::new(target).with_starttls(
            Some(crate::starttls::StarttlsProtocol::SMTP),
            Some("mail.example.com".to_string()),
            true,
        );

        assert_eq!(
            tester.starttls,
            Some(crate::starttls::StarttlsProtocol::SMTP)
        );
        assert_eq!(
            tester.starttls_hostname.as_deref(),
            Some("mail.example.com")
        );
        assert!(tester.starttls_server_mode);
        assert_eq!(
            tester.probe_addr().expect("addresses should resolve"),
            "127.0.0.1:25".parse().unwrap()
        );
    }

    #[tokio::test]
    async fn test_lucky13_inactive_target_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let target = localhost_target(port);

        let tester = Lucky13Tester::new(target);
        let result = tester.test().await.unwrap();

        assert!(!result.vulnerable);
        assert!(!result.cbc_supported);
        assert!(result.inconclusive, "{result:?}");
        assert!(
            result.details.to_ascii_lowercase().contains("inconclusive"),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn test_lucky13_rejects_target_without_probe_addresses() {
        let mut target = localhost_target(443);
        target.ip_addresses.clear();

        assert!(Lucky13Tester::new(target).test().await.is_err());
    }

    #[cfg_attr(windows, ignore = "transport error classification differs on Windows")]
    #[tokio::test]
    async fn test_lucky13_closed_handshake_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (socket, _) = listener
                .accept()
                .await
                .expect("test server should accept the probe connection");
            drop(socket);
        });

        let target = localhost_target(port);

        let tester = Lucky13Tester::new(target);
        let result = tester.test().await.unwrap();

        assert!(!result.cbc_supported);
        assert!(result.inconclusive, "{result:?}");
        tokio::time::timeout(std::time::Duration::from_secs(1), server)
            .await
            .expect("test server should accept the probe connection")
            .expect("test server task should complete");
    }

    #[tokio::test]
    async fn test_lucky13_detects_a_successful_cbc_handshake() {
        use openssl::asn1::Asn1Time;
        use openssl::bn::BigNum;
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;
        use openssl::ssl::{SslAcceptor, SslMethod, SslVersion};
        use openssl::x509::{X509Builder, X509NameBuilder};
        use std::time::Duration;

        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "localhost").unwrap();
        let name = name.build();
        let mut certificate = X509Builder::new().unwrap();
        certificate.set_version(2).unwrap();
        let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
        certificate.set_serial_number(&serial).unwrap();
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
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        acceptor
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        let acceptor = std::sync::Arc::new(acceptor.build());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let stream = socket.into_std().unwrap();
            stream.set_nonblocking(false).unwrap();
            // The raw probe stops after the ServerHello; accept off the
            // runtime thread so the probe can run concurrently.
            tokio::task::spawn_blocking(move || {
                let _ = acceptor.accept(stream);
            })
            .await
            .unwrap();
        });

        let result = Lucky13Tester::new(localhost_target(addr.port()))
            .test()
            .await
            .unwrap();
        server.await.unwrap();

        assert!(result.cbc_supported, "{result:?}");
        assert!(!result.inconclusive, "{result:?}");
    }

    #[tokio::test]
    async fn test_lucky13_treats_tls_handshake_failure_as_no_cbc_support() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            // The two refused ClientHellos of the CBC list per probed version
            // (TLS 1.2, 1.1, 1.0, SSL 3.0).
            for _ in 0..8 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut client_hello_header = [0u8; 5];
                socket.read_exact(&mut client_hello_header).await.unwrap();
                let client_hello_len =
                    u16::from_be_bytes([client_hello_header[3], client_hello_header[4]]) as usize;
                let mut client_hello_body = vec![0u8; client_hello_len];
                socket.read_exact(&mut client_hello_body).await.unwrap();
                socket
                    .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
                    .await
                    .unwrap();
            }
        });

        let result = Lucky13Tester::new(localhost_target(port))
            .test()
            .await
            .unwrap();
        server.await.unwrap();

        assert!(!result.cbc_supported, "{result:?}");
        assert!(!result.inconclusive, "{result:?}");
        assert!(result.details.contains("does not support CBC"));
    }
}
