// Sweet32 Vulnerability Test
// CVE-2016-2183 (3DES in TLS)
//
// Sweet32 is a birthday attack against 64-bit block ciphers. After ~2^32 blocks
// under one key, collisions become likely, allowing plaintext recovery. In TLS
// the affected primitive is 3DES (DES-EDE-CBC). Blowfish is not standardized as
// a TLS cipher suite — the Blowfish Sweet32 variant (CVE-2016-6329) targets
// protocols like OpenVPN, not TLS — so it is not probed here.

use super::cipher_probe::{CipherProbeOptions, CipherProbeStatus, probe_cipher_suite};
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
    test_all_ips: bool,
}

/// 3DES (64-bit block) cipher suites (IANA wire IDs) paired with display names.
/// Probed by cipher-suite ID over a raw ClientHello because the vendored OpenSSL
/// build is compiled without 3DES, so `set_cipher_list` cannot offer these names
/// — an OpenSSL probe would always report them unsupported regardless of the
/// server (a false negative for Sweet32).
const SWEET32_3DES_CIPHER_SUITES: &[(u16, &str)] = &[
    (0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x0013, "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA"),
    (0x001B, "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA"),
    (0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC00D, "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC003, "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC017, "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA"),
    (0x008B, "TLS_PSK_WITH_3DES_EDE_CBC_SHA"),
    (0x001F, "TLS_KRB5_WITH_3DES_EDE_CBC_SHA"),
    (0x0023, "TLS_KRB5_WITH_3DES_EDE_CBC_MD5"),
];

/// Protocol versions probed for 3DES support. 3DES suites are offered from
/// SSL 3.0 through TLS 1.2 (TLS 1.3 dropped them entirely).
const SWEET32_PROBE_PROTOCOLS: &[Protocol] = &[Protocol::TLS12, Protocol::TLS10];

impl Sweet32Tester {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            starttls: None,
            starttls_server_mode: false,
            starttls_hostname: None,
            sni_hostname: None,
            test_all_ips: false,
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
    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni_hostname = sni;
        self
    }

    pub fn with_test_all_ips(mut self, enable: bool) -> Self {
        self.test_all_ips = enable;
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

    /// Test for 3DES cipher support.
    ///
    /// Returns `(supported_names, inconclusive)`. Each suite is probed by its
    /// wire cipher-suite ID; a ServerHello means the server offers 3DES.
    async fn test_3des_ciphers(&self) -> Result<(Vec<String>, bool)> {
        let mut supported = Vec::new();
        let mut inconclusive = false;

        for (hexcode, name) in SWEET32_3DES_CIPHER_SUITES {
            match probe_cipher_suite(
                &self.target,
                *hexcode,
                SWEET32_PROBE_PROTOCOLS,
                CipherProbeOptions {
                    starttls: self.starttls,
                    sni_override: self.sni_hostname.as_deref(),
                    starttls_hostname: self.starttls_hostname.as_deref(),
                    starttls_server_mode: self.starttls_server_mode,
                    test_all_ips: self.test_all_ips,
                },
            )
            .await
            {
                CipherProbeStatus::Supported => supported.push((*name).to_string()),
                CipherProbeStatus::NotSupported => {}
                CipherProbeStatus::Inconclusive => inconclusive = true,
            }
        }

        Ok((supported, inconclusive))
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::vulnerabilities::test_support::localhost_target;
    use std::net::{SocketAddr, TcpListener as StdTcpListener};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    async fn spawn_cipher_response_server(response: Vec<u8>, max_accepts: usize) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..max_accepts {
                let (mut socket, _) = listener.accept().await.expect("listener should accept");
                let mut request = [0u8; 1024];
                let _ = socket.read(&mut request).await;
                socket
                    .write_all(&response)
                    .await
                    .expect("cipher response should be sent");
            }
        });
        addr
    }

    fn server_hello() -> Vec<u8> {
        let mut response = vec![0u8; 43];
        response[0..9].copy_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x26, 0x02, 0x00, 0x00, 0x22]);
        response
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
        const HANDSHAKE_FAILURE_ALERT: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
        let rejected_addr = spawn_cipher_response_server(
            HANDSHAKE_FAILURE_ALERT.to_vec(),
            SWEET32_3DES_CIPHER_SUITES.len() * SWEET32_PROBE_PROTOCOLS.len(),
        )
        .await;
        let rejected = Sweet32Tester::new(localhost_target(rejected_addr.port()))
            .test()
            .await
            .unwrap();
        assert!(!rejected.vulnerable);
        assert!(!rejected.inconclusive);

        let supported_addr =
            spawn_cipher_response_server(server_hello(), SWEET32_3DES_CIPHER_SUITES.len()).await;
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

    #[test]
    fn test_sweet32_result_details_contains_cipher() {
        let result = Sweet32TestResult::from_des3_probe(
            vec!["TLS_RSA_WITH_3DES_EDE_CBC_SHA".to_string()],
            false,
        );
        assert!(result.details.contains("3DES_EDE"));
    }
}
