// Sweet32 Vulnerability Test
// CVE-2016-2183 (3DES in TLS)
//
// Sweet32 is a birthday attack against 64-bit block ciphers. After ~2^32 blocks
// under one key, collisions become likely, allowing plaintext recovery. The CVE
// names 3DES, but every 64-bit block cipher in TLS has the same birthday bound:
// IDEA, DES and RC2 as well, which testssl.sh's SWEET32 check covers too. The
// Blowfish variant (CVE-2016-6329) targets protocols like OpenVPN, not TLS.

use super::cipher_probe::{CipherProbeOptions, probe_supported_suites};
use crate::Result;
use crate::protocols::Protocol;
use crate::utils::network::Target;

mod result;

pub use result::Sweet32TestResult;

/// Sweet32 vulnerability tester
pub struct Sweet32Tester {
    target: Target,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_server_mode: bool,
    starttls_hostname: Option<String>,
    sni_hostname: Option<String>,
    /// Versions the protocol scan found refused; an unanswered probe in
    /// one of them is a refusal.
    refused_protocols: Vec<Protocol>,
}

/// 64-bit block cipher suites (IANA wire IDs) paired with display names: every
/// 3DES, IDEA, DES and RC2 suite testssl.sh's SWEET32 check offers. Probed by
/// cipher-suite ID over a raw ClientHello because the vendored OpenSSL build is
/// compiled without them, so `set_cipher_list` cannot offer these names — an
/// OpenSSL probe would always report them unsupported regardless of the server
/// (a false negative for Sweet32).
const SWEET32_3DES_CIPHER_SUITES: &[(u16, &str)] = &[
    (0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x0013, "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA"),
    (0x0010, "TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x000D, "TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA"),
    (0x001B, "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA"),
    (0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC00D, "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC003, "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC017, "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA"),
    (0xC01A, "TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA"),
    (0xC01B, "TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC01C, "TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA"),
    (0x008B, "TLS_PSK_WITH_3DES_EDE_CBC_SHA"),
    (0x008F, "TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA"),
    (0x0093, "TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA"),
    (0xC034, "TLS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA"),
    (0x001F, "TLS_KRB5_WITH_3DES_EDE_CBC_SHA"),
    (0x0023, "TLS_KRB5_WITH_3DES_EDE_CBC_MD5"),
    (0x0007, "TLS_RSA_WITH_IDEA_CBC_SHA"),
    (0x0021, "TLS_KRB5_WITH_IDEA_CBC_SHA"),
    (0x0025, "TLS_KRB5_WITH_IDEA_CBC_MD5"),
    (0x0009, "TLS_RSA_WITH_DES_CBC_SHA"),
    (0x0015, "TLS_DHE_RSA_WITH_DES_CBC_SHA"),
    (0x0012, "TLS_DHE_DSS_WITH_DES_CBC_SHA"),
    (0x000F, "TLS_DH_RSA_WITH_DES_CBC_SHA"),
    (0x000C, "TLS_DH_DSS_WITH_DES_CBC_SHA"),
    (0x001A, "TLS_DH_anon_WITH_DES_CBC_SHA"),
    (0x001E, "TLS_KRB5_WITH_DES_CBC_SHA"),
    (0x0022, "TLS_KRB5_WITH_DES_CBC_MD5"),
    (0x0062, "TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA"),
    (0x0063, "TLS_DHE_DSS_EXPORT1024_WITH_DES_CBC_SHA"),
    (0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"),
    (0x0014, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA"),
    (0x0011, "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA"),
    (0x000E, "TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA"),
    (0x000B, "TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA"),
    (0x0019, "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA"),
    (0x0026, "TLS_KRB5_EXPORT_WITH_DES_CBC_40_SHA"),
    (0x0029, "TLS_KRB5_EXPORT_WITH_DES_CBC_40_MD5"),
    (0x0006, "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5"),
    (0x0061, "TLS_RSA_EXPORT1024_WITH_RC2_CBC_56_MD5"),
    (0x0027, "TLS_KRB5_EXPORT_WITH_RC2_CBC_40_SHA"),
    (0x002A, "TLS_KRB5_EXPORT_WITH_RC2_CBC_40_MD5"),
];

/// Protocol versions probed for 64-bit block cipher support. They are offered from
/// SSL 3.0 through TLS 1.2 (TLS 1.3 dropped them entirely); SSL 3.0 is probed
/// on its own, since an SSL 3.0-only server answers a TLS hello with an SSL
/// 3.0 ServerHello, which settles nothing about the TLS version probed.
const SWEET32_PROBE_PROTOCOLS: &[Protocol] = &[Protocol::TLS12, Protocol::TLS10, Protocol::SSLv3];

impl Sweet32Tester {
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

    /// Configure STARTTLS negotiation before each 3DES cipher probe. `hostname`
    /// is the STARTTLS negotiation hostname (e.g. XMPP `to=` via --xmpphost).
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

    /// Configure an explicit SNI hostname (e.g. `--sni-name`) for each probe.
    /// The versions the protocol scan found conclusively refused.
    pub fn with_refused_protocols(mut self, refused: Vec<Protocol>) -> Self {
        self.refused_protocols = refused;
        self
    }

    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni_hostname = sni;
        self
    }

    /// Test for Sweet32 vulnerability
    pub async fn test(&self) -> Result<Sweet32TestResult> {
        let (des3_ciphers, des3_inconclusive) = self.test_3des_ciphers().await?;

        Ok(Sweet32TestResult::from_des3_probe(
            des3_ciphers,
            des3_inconclusive,
        ))
    }

    /// Test for 64-bit block cipher support.
    ///
    /// Returns `(supported_names, inconclusive)`; see
    /// [`probe_supported_suites`] for the probe strategy.
    async fn test_3des_ciphers(&self) -> Result<(Vec<String>, bool)> {
        Ok(probe_supported_suites(
            &self.target,
            SWEET32_3DES_CIPHER_SUITES,
            SWEET32_PROBE_PROTOCOLS,
            CipherProbeOptions {
                starttls: self.starttls,
                sni_override: self.sni_hostname.as_deref(),
                starttls_hostname: self.starttls_hostname.as_deref(),
                starttls_server_mode: self.starttls_server_mode,
                refused_protocols: &self.refused_protocols,
            },
        )
        .await)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::vulnerabilities::test_support::localhost_target;
    use std::net::{SocketAddr, TcpListener as StdTcpListener};
    use tokio::{io::AsyncWriteExt, net::TcpListener};

    /// Serve `max_accepts` connections, answering each ClientHello with
    /// `reply(client_hello)`.
    async fn spawn_cipher_response_server(
        reply: fn(&[u8]) -> Vec<u8>,
        max_accepts: usize,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..max_accepts {
                let (mut socket, _) = listener.accept().await.expect("listener should accept");
                let client_hello =
                    crate::vulnerabilities::test_support::read_client_hello(&mut socket).await;
                socket
                    .write_all(&reply(&client_hello))
                    .await
                    .expect("cipher response should be sent");
            }
        });
        addr
    }

    fn handshake_failure_alert(_client_hello: &[u8]) -> Vec<u8> {
        vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]
    }

    #[test]
    fn test_sweet32_result_not_vulnerable() {
        let result = Sweet32TestResult::from_des3_probe(Vec::new(), false);
        assert!(!result.vulnerable);
        assert!(result.des3_ciphers.is_empty());
    }

    #[test]
    fn test_sweet32_result_vulnerable() {
        let result = Sweet32TestResult::from_des3_probe(
            vec!["TLS_RSA_WITH_3DES_EDE_CBC_SHA".to_string()],
            false,
        );
        assert!(result.vulnerable);
        assert_eq!(result.des3_ciphers.len(), 1);
    }

    #[tokio::test]
    async fn test_sweet32_inactive_target_is_inconclusive() {
        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let target = localhost_target(port);

        let tester = Sweet32Tester::new(target);
        let result = tester.test().await.unwrap();
        assert!(!result.vulnerable);
        assert!(result.inconclusive);
        assert!(result.des3_ciphers.is_empty());
        assert!(
            result.details.to_ascii_lowercase().contains("inconclusive"),
            "inactive target must not be reported as a clean SWEET32 pass: {}",
            result.details
        );
    }

    #[tokio::test]
    async fn test_sweet32_classifies_rejected_and_supported_ciphers() {
        // A refused screening ClientHello per protocol settles the verdict.
        let rejected_addr =
            spawn_cipher_response_server(handshake_failure_alert, SWEET32_PROBE_PROTOCOLS.len())
                .await;
        let rejected = Sweet32Tester::new(localhost_target(rejected_addr.port()))
            .test()
            .await
            .unwrap();
        assert!(!rejected.vulnerable);
        assert!(!rejected.inconclusive);

        // One screening ClientHello for the whole family, then one per suite.
        let supported_addr = spawn_cipher_response_server(
            crate::vulnerabilities::test_support::server_hello_accepting,
            SWEET32_3DES_CIPHER_SUITES.len() + 1,
        )
        .await;
        let supported = Sweet32Tester::new(localhost_target(supported_addr.port()))
            .test()
            .await
            .unwrap();
        assert!(supported.vulnerable);
        assert!(!supported.inconclusive);
        assert_eq!(
            supported.des3_ciphers.len(),
            SWEET32_3DES_CIPHER_SUITES.len()
        );
    }

    /// An IDEA-only server (64-bit block, same birthday bound as 3DES) is
    /// SWEET32-exposed; the probe offered only 3DES suites and passed it.
    #[tokio::test]
    async fn test_sweet32_detects_idea_only_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.expect("listener should accept");
                let record =
                    crate::vulnerabilities::test_support::read_client_hello(&mut socket).await;
                let offers_idea =
                    crate::vulnerabilities::test_support::offered_cipher_suites(&record)
                        .contains(&0x0007);
                let reply = if offers_idea {
                    crate::vulnerabilities::test_support::server_hello_selecting(0x0007)
                } else {
                    vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]
                };
                socket.write_all(&reply).await.unwrap();
            }
        });

        let result = Sweet32Tester::new(localhost_target(addr.port()))
            .test()
            .await
            .unwrap();

        assert!(result.vulnerable, "{result:?}");
        assert_eq!(result.des3_ciphers, ["TLS_RSA_WITH_IDEA_CBC_SHA"]);
    }

    /// An SSL 3.0-only server answers every TLS hello with an SSL 3.0
    /// ServerHello (OpenSSL 1.0.2 `s_server -ssl3`): the TLS probes settle
    /// nothing and the protocol scan finds TLS 1.0-1.2 refused, so 3DES was
    /// reported absent although the server negotiates DES-CBC3-SHA.
    #[tokio::test]
    async fn test_sweet32_detects_ssl3_only_server() {
        let addr = crate::vulnerabilities::test_support::spawn_ssl3_only_server(&[0x000a]).await;
        let result = Sweet32Tester::new(localhost_target(addr.port()))
            .with_refused_protocols(vec![Protocol::TLS12, Protocol::TLS11, Protocol::TLS10])
            .test()
            .await
            .unwrap();

        assert!(result.vulnerable, "{result:?}");
        assert_eq!(result.des3_ciphers, ["TLS_RSA_WITH_3DES_EDE_CBC_SHA"]);
    }

    #[test]
    fn test_sweet32_result_details_contains_cipher() {
        let result = Sweet32TestResult::from_des3_probe(
            vec!["TLS_RSA_WITH_3DES_EDE_CBC_SHA".to_string()],
            false,
        );
        assert!(result.details.contains("3DES_EDE"));
    }
}
