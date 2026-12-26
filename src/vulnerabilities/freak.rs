// FREAK (Factoring RSA Export Keys) Vulnerability Test
// CVE-2015-0204
//
// FREAK allows attackers to force the use of weak 512-bit RSA export keys
// by manipulating the TLS handshake, making it possible to factor the key
// and decrypt the connection.

use super::cipher_probe::{CipherProbeOptions, CipherProbeStatus, probe_cipher_suite};
use crate::Result;
use crate::protocols::Protocol;
use crate::utils::network::Target;

mod result;

pub use result::FreakTestResult;

/// FREAK vulnerability tester
pub struct FreakTester {
    target: Target,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_server_mode: bool,
    starttls_hostname: Option<String>,
    sni_hostname: Option<String>,
    /// Versions the protocol scan found refused; an unanswered probe in
    /// one of them is a refusal.
    refused_protocols: Vec<Protocol>,
}

/// RSA_EXPORT cipher suites (legacy wire IDs) paired with display names. Probed
/// by cipher-suite ID over a raw ClientHello because the vendored OpenSSL build
/// is compiled without export ciphers, so `set_cipher_list` cannot offer them —
/// an OpenSSL probe would always report them unsupported regardless of the
/// server (a false negative for FREAK).
const EXPORT_RSA_CIPHER_SUITES: &[(u16, &str)] = &[
    (0x0003, "EXP-RC4-MD5"),
    (0x0006, "EXP-RC2-CBC-MD5"),
    (0x0008, "EXP-DES-CBC-SHA"),
    (0x0062, "EXP1024-DES-CBC-SHA"),
    (0x0064, "EXP1024-RC4-SHA"),
    (0x0060, "EXP1024-RC4-MD5"),
    (0x0061, "EXP1024-RC2-CBC-MD5"),
];

/// Protocol versions probed for export-RSA support. A FREAK-vulnerable server
/// accepts an RSA_EXPORT key exchange even under a modern protocol, so TLS 1.2
/// is the primary signal with TLS 1.0 as a fallback. SSL 3.0 is probed on
/// its own, since an SSL 3.0-only server answers a TLS hello with an SSL 3.0
/// ServerHello, which settles nothing about the TLS version probed.
const FREAK_PROBE_PROTOCOLS: &[Protocol] = &[Protocol::TLS12, Protocol::TLS10, Protocol::SSLv3];

impl FreakTester {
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

    /// Configure STARTTLS negotiation before each export-RSA cipher probe.
    /// `hostname` is the STARTTLS negotiation hostname (e.g. XMPP `to=`).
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

    /// Test for FREAK vulnerability
    pub async fn test(&self) -> Result<FreakTestResult> {
        let (export_ciphers, export_inconclusive) = self.test_export_ciphers().await?;

        Ok(FreakTestResult::from_export_probe(
            export_ciphers,
            export_inconclusive,
        ))
    }

    /// Test for RSA export cipher support.
    ///
    /// Returns `(supported_names, inconclusive)`. Each suite is probed by its
    /// wire cipher-suite ID; a ServerHello means the server accepted an
    /// export-RSA key exchange (FREAK).
    async fn test_export_ciphers(&self) -> Result<(Vec<String>, bool)> {
        let mut supported = Vec::new();
        let mut inconclusive = false;

        for (hexcode, name) in EXPORT_RSA_CIPHER_SUITES {
            match probe_cipher_suite(
                &self.target,
                *hexcode,
                FREAK_PROBE_PROTOCOLS,
                CipherProbeOptions {
                    starttls: self.starttls,
                    sni_override: self.sni_hostname.as_deref(),
                    starttls_hostname: self.starttls_hostname.as_deref(),
                    starttls_server_mode: self.starttls_server_mode,
                    refused_protocols: &self.refused_protocols,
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
    use tokio::net::TcpListener;

    #[test]
    fn test_freak_result_details_mentions_cipher_count() {
        let result = FreakTestResult::from_export_probe(
            vec!["EXP-RC4-MD5".to_string(), "EXP-RC2-CBC-MD5".to_string()],
            false,
        );
        assert!(result.details.contains("2 RSA export cipher"));
    }

    /// A server that reads each ClientHello and replies with a fatal
    /// `handshake_failure` TLS alert, i.e. it conclusively rejects every offered
    /// cipher — the behaviour of a real TLS server that does not support the
    /// probed export suite.
    async fn spawn_rejecting_server(max_accepts: usize) -> SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // record: Alert (0x15), TLS 1.2 (0x0303), len 2, fatal (0x02),
        // handshake_failure (0x28).
        const HANDSHAKE_FAILURE_ALERT: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut remaining = max_accepts;
            while remaining > 0 {
                let (mut socket, _) = listener.accept().await.expect("listener should accept");
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let _ = socket.write_all(&HANDSHAKE_FAILURE_ALERT).await;
                remaining -= 1;
            }
        });
        addr
    }

    async fn spawn_supporting_server() -> SocketAddr {
        use tokio::io::AsyncWriteExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut remaining = EXPORT_RSA_CIPHER_SUITES.len();
            while remaining > 0 {
                let (mut socket, _) = listener.accept().await.expect("listener should accept");
                let client_hello =
                    crate::vulnerabilities::test_support::read_client_hello(&mut socket).await;
                let server_hello =
                    crate::vulnerabilities::test_support::server_hello_accepting(&client_hello);
                socket
                    .write_all(&server_hello)
                    .await
                    .expect("server hello should be sent");
                remaining -= 1;
            }
        });
        addr
    }

    #[tokio::test]
    async fn test_freak_tester_no_export_support() {
        // 7 export suites probed across 3 protocols => up to 21 connections.
        let addr = spawn_rejecting_server(EXPORT_RSA_CIPHER_SUITES.len() * 3).await;
        let target = localhost_target(addr.port());

        let tester = FreakTester::new(target);
        let result = tester.test().await.unwrap();
        assert!(!result.vulnerable);
        assert!(!result.inconclusive);
        assert!(result.export_ciphers.is_empty());
    }

    #[tokio::test]
    async fn test_freak_tester_detects_export_cipher_support() {
        let addr = spawn_supporting_server().await;
        let target = localhost_target(addr.port());

        let result = FreakTester::new(target).test().await.unwrap();

        assert!(result.vulnerable);
        assert!(!result.inconclusive);
        assert_eq!(result.export_ciphers.len(), EXPORT_RSA_CIPHER_SUITES.len());
    }

    /// An SSL 3.0-only server (OpenSSL 1.0.2 `s_server -ssl3`) answers TLS
    /// hellos with an SSL 3.0 ServerHello, which settles nothing about the
    /// TLS version probed, so its export-RSA suites were reported absent.
    /// testssl.sh `run_freak` reads a lower-version ServerHello as support.
    #[tokio::test]
    async fn test_freak_detects_ssl3_only_export_server() {
        let addr = crate::vulnerabilities::test_support::spawn_ssl3_only_server(&[0x0003]).await;
        let result = FreakTester::new(localhost_target(addr.port()))
            .with_refused_protocols(vec![Protocol::TLS12, Protocol::TLS11, Protocol::TLS10])
            .test()
            .await
            .unwrap();

        assert!(result.vulnerable, "{result:?}");
        assert!(!result.inconclusive, "{result:?}");
        assert_eq!(result.export_ciphers, ["EXP-RC4-MD5"]);
    }

    #[tokio::test]
    async fn test_freak_inactive_target_is_inconclusive() {
        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let target = localhost_target(port);

        let tester = FreakTester::new(target);
        let result = tester.test().await.unwrap();
        assert!(!result.vulnerable);
        assert!(result.inconclusive);
        assert!(result.export_ciphers.is_empty());
        assert!(
            result.details.to_ascii_lowercase().contains("inconclusive"),
            "inactive target must not be reported as a clean FREAK pass: {}",
            result.details
        );
    }
}
