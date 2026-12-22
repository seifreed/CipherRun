// Signature Algorithm Enumeration

pub(crate) mod server_flight;

use crate::Result;
use crate::protocols::groups::GroupProbeOutcome;
use crate::utils::network::Target;
use serde::{Deserialize, Serialize};
use server_flight::ServerFlight;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureAlgorithm {
    pub name: String,
    pub iana_value: u16,
    pub supported: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureEnumerationResult {
    pub algorithms: Vec<SignatureAlgorithm>,
    #[serde(default)]
    pub inconclusive: bool,
}

/// Forward-secret RSA-authenticated suites offered when probing RSA schemes
/// (PKCS#1 and PSS). Only (EC)DHE key exchanges carry a signed
/// ServerKeyExchange. The legacy 3DES, RC4, NULL, Camellia and SEED suites
/// are included so servers offering only those (rc4/3des/null.badssl.com)
/// are measured instead of refusing every probe.
const RSA_SIGNATURE_PROBE_CIPHERS: &[u16] = &[
    0xc030, 0xc02f, 0xcca8, 0xc028, 0xc027, 0xc014, 0xc013, 0x009f, 0x009e, 0xccaa, 0x006b, 0x0067,
    0x0039, 0x0033, 0x0088, 0x0045, 0x009a, 0xc012, 0x0016, 0xc011, 0xc010,
];

/// DHE-DSS suites offered when probing DSA schemes.
const DSA_SIGNATURE_PROBE_CIPHERS: &[u16] =
    &[0x00a3, 0x00a2, 0x006a, 0x0040, 0x0038, 0x0032, 0x0013];

/// ECDHE-ECDSA suites offered when probing ECDSA and EdDSA schemes, legacy
/// 3DES, RC4 and NULL included.
const ECDSA_SIGNATURE_PROBE_CIPHERS: &[u16] = &[
    0xc02c, 0xc02b, 0xcca9, 0xc024, 0xc023, 0xc00a, 0xc009, 0xc008, 0xc007, 0xc006,
];

/// Suites matching the certificate type a scheme needs. Offering both
/// authentication types at once lets dual-certificate servers (google.com)
/// pick the ECDSA certificate from the cipher list and then refuse an
/// RSA-only signature_algorithms extension with handshake_failure.
fn signature_probe_ciphers(scheme: u16) -> &'static [u16] {
    match scheme {
        // ecdsa_* (0x??03), ed25519 (0x0807), ed448 (0x0808)
        s if s & 0xff == 0x03 || s == 0x0807 || s == 0x0808 => ECDSA_SIGNATURE_PROBE_CIPHERS,
        // dsa_* (0x??02)
        s if s & 0xff == 0x02 => DSA_SIGNATURE_PROBE_CIPHERS,
        _ => RSA_SIGNATURE_PROBE_CIPHERS,
    }
}

/// Enumerated signature schemes: (IANA code point, IANA name, probed over
/// TLS 1.2). The name is also the OpenSSL name for the TLS 1.3 probe. PSS
/// keys and ML-DSA (draft-ietf-tls-mldsa) are probed over TLS 1.3 only; the
/// legacy MD5, SHA-1, SHA-224 and DSA schemes (RFC 5246, deprecated by
/// RFC 9155) over TLS 1.2 only, as sslscan and testssl do.
const SIGNATURE_SCHEMES: &[(u16, &str, bool)] = &[
    (0x0101, "rsa_pkcs1_md5", true),
    (0x0201, "rsa_pkcs1_sha1", true),
    (0x0202, "dsa_sha1", true),
    (0x0203, "ecdsa_sha1", true),
    (0x0301, "rsa_pkcs1_sha224", true),
    (0x0302, "dsa_sha224", true),
    (0x0303, "ecdsa_sha224", true),
    (0x0402, "dsa_sha256", true),
    (0x0502, "dsa_sha384", true),
    (0x0602, "dsa_sha512", true),
    (0x0401, "rsa_pkcs1_sha256", true),
    (0x0501, "rsa_pkcs1_sha384", true),
    (0x0601, "rsa_pkcs1_sha512", true),
    (0x0403, "ecdsa_secp256r1_sha256", true),
    (0x0503, "ecdsa_secp384r1_sha384", true),
    (0x0603, "ecdsa_secp521r1_sha512", true),
    (0x0804, "rsa_pss_rsae_sha256", true),
    (0x0805, "rsa_pss_rsae_sha384", true),
    (0x0806, "rsa_pss_rsae_sha512", true),
    (0x0807, "ed25519", true),
    (0x0808, "ed448", true),
    (0x0809, "rsa_pss_pss_sha256", false),
    (0x080a, "rsa_pss_pss_sha384", false),
    (0x080b, "rsa_pss_pss_sha512", false),
    (0x0904, "mldsa44", false),
    (0x0905, "mldsa65", false),
    (0x0906, "mldsa87", false),
];

/// IANA name of a TLS signature scheme code point.
pub(crate) fn signature_scheme_name(scheme: u16) -> Option<&'static str> {
    SIGNATURE_SCHEMES
        .iter()
        .find(|(value, _, _)| *value == scheme)
        .map(|(_, name, _)| *name)
}

/// TLS 1.3 CertificateVerify allows only curve-bound ECDSA and the 0x08xx and
/// later schemes: RSA PKCS#1 v1.5, DSA, MD5, SHA-1 and SHA-224 are forbidden
/// (RFC 8446 4.2.3).
fn is_tls13_scheme(scheme: u16) -> bool {
    matches!(scheme, 0x0403 | 0x0503 | 0x0603) || scheme >= 0x0800
}

pub struct SignatureTester {
    target: Target,
    sni_hostname: Option<String>,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_hostname: Option<String>,
    starttls_server_mode: bool,
}

impl SignatureTester {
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

    fn probe_addr(&self) -> Result<std::net::SocketAddr> {
        crate::utils::target_addrs::first_socket_addr(&self.target)
    }

    /// Offer `iana_value` as the only TLS 1.2 signature scheme: `Some(true)`
    /// when the server signs its key exchange with it, `Some(false)` when it
    /// signs with another scheme or refuses, `None` when no answer was read.
    async fn probe_tls12_signature_scheme(
        &self,
        addr: std::net::SocketAddr,
        iana_value: u16,
        sni_hostname: Option<&str>,
        starttls_hostname: &str,
    ) -> Result<Option<bool>> {
        use crate::protocols::Protocol;
        use crate::protocols::handshake::ClientHelloBuilder;
        use std::time::Duration;
        use tokio::io::AsyncWriteExt;
        use tokio::time::timeout;

        let connect_timeout = Duration::from_secs(10);
        let read_timeout = Duration::from_secs(5);
        let [hash_byte, sig_byte] = iana_value.to_be_bytes();

        let stream = if let Some(starttls) = self.starttls {
            crate::utils::network::connect_with_starttls(
                addr,
                connect_timeout,
                Some(starttls),
                starttls_hostname,
                self.starttls_server_mode,
            )
            .await
        } else {
            crate::utils::network::connect_with_timeout(addr, connect_timeout, None).await
        };
        let mut stream = match stream {
            Ok(stream) => stream,
            Err(error) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "signatures.probe.connect_failed", error_code = error.observability_code(), "Signature-algorithm probe could not connect");
                return Ok(None);
            }
        };

        // Build ClientHello with only this one signature algorithm so the server
        // must use a certificate signed with a compatible algorithm or reject.
        let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
        builder.add_ciphers(signature_probe_ciphers(iana_value));
        if let Some(sni) = sni_hostname
            && builder.add_sni(sni).is_err()
        {
            return Ok(None);
        }
        builder.add_supported_groups(&[0x001d, 0x0017, 0x0018, 0x0019])?;
        builder.add_signature_algorithms(&[(hash_byte, sig_byte)])?;
        builder.add_session_ticket();
        builder.add_renegotiation_info();

        let client_hello = builder.build()?;

        let probe = timeout(read_timeout, async {
            stream.write_all(&client_hello).await?;
            Ok::<ServerFlight, std::io::Error>(server_flight::read_server_flight(&mut stream).await)
        })
        .await;

        Ok(match probe {
            Ok(Ok(ServerFlight::Signed(scheme))) => Some(scheme == iana_value),
            Ok(Ok(ServerFlight::Alert)) => Some(false),
            Ok(Ok(ServerFlight::Undetermined)) | Ok(Err(_)) | Err(_) => None,
        })
    }

    pub async fn enumerate_signatures(&self) -> Result<SignatureEnumerationResult> {
        let addr = self.probe_addr()?;

        let sni_hostname = crate::utils::network::sni_hostname_for_target(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );
        let starttls_hostname = self
            .starttls_hostname
            .clone()
            .unwrap_or_else(|| self.target.hostname.clone());

        // Probe each algorithm individually: send a TLS 1.2 ClientHello advertising
        // only that algorithm in the signature_algorithms extension and only
        // (EC)DHE suites, then read the ServerKeyExchange. The algorithm is
        // supported only if the server signed its key exchange with it. A
        // ServerHello alone proves nothing: servers that find no usable offered
        // scheme often fall back to a default (typically rsa_pkcs1_sha1).
        let mut detected_sigs: Vec<u16> = Vec::new();
        let mut saw_inconclusive_probe = false;
        let mut saw_conclusive_probe = false;

        for &(iana_value, _, _) in SIGNATURE_SCHEMES.iter().filter(|scheme| scheme.2) {
            match self
                .probe_tls12_signature_scheme(
                    addr,
                    iana_value,
                    sni_hostname.as_deref(),
                    &starttls_hostname,
                )
                .await?
            {
                Some(true) => {
                    saw_conclusive_probe = true;
                    detected_sigs.push(iana_value);
                }
                Some(false) => saw_conclusive_probe = true,
                None => saw_inconclusive_probe = true,
            }
        }

        // TLS 1.3 servers (and ML-DSA, which only exists in TLS 1.3) sign
        // the encrypted CertificateVerify, which a raw probe cannot read:
        // offer one scheme at a time through OpenSSL, which aborts unless
        // the server signs with the offered scheme.
        let tls13 = crate::protocols::groups::GroupTester::new(self.target.clone())
            .with_sni(self.sni_hostname.clone())
            .with_starttls(self.starttls, self.starttls_hostname.clone())
            .with_starttls_server_mode(self.starttls_server_mode);
        for &(iana_value, name, _) in SIGNATURE_SCHEMES {
            if detected_sigs.contains(&iana_value) || !is_tls13_scheme(iana_value) {
                continue;
            }
            match tls13.probe_tls13_signature_scheme(name).await {
                GroupProbeOutcome::Supported => {
                    saw_conclusive_probe = true;
                    detected_sigs.push(iana_value);
                }
                GroupProbeOutcome::NotSupported => saw_conclusive_probe = true,
                // Unprobeable: the local OpenSSL cannot offer the scheme.
                GroupProbeOutcome::Inconclusive | GroupProbeOutcome::Unprobeable => {
                    saw_inconclusive_probe = true
                }
            }
        }

        let algorithms = SIGNATURE_SCHEMES
            .iter()
            .map(|&(iana_value, name, _)| SignatureAlgorithm {
                name: name.to_string(),
                iana_value,
                supported: detected_sigs.contains(&iana_value),
            })
            .collect();

        Ok(SignatureEnumerationResult {
            algorithms,
            inconclusive: saw_inconclusive_probe && !saw_conclusive_probe,
        })
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_signature_enumeration_success_sets_supported() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test assertion should succeed");
        let addr = listener
            .local_addr()
            .expect("test assertion should succeed");

        tokio::spawn(async move {
            if let Ok((socket, _)) = listener.accept().await {
                let _ = socket.try_write(&[0x16, 0x03, 0x03, 0x00, 0x01]);
            }
        });

        let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
            .expect("test assertion should succeed");
        let tester = SignatureTester::new(target);

        let result = tester
            .enumerate_signatures()
            .await
            .expect("test assertion should succeed");

        // Mock server sends a malformed/minimal response; probes should fail and
        // no algorithms should be detected as supported against this fake server.
        assert!(result.algorithms.iter().all(|a| !a.supported));
        assert!(result.inconclusive);
    }

    #[tokio::test]
    async fn tls13_only_ml_dsa_server_reports_its_ml_dsa_scheme() {
        // 21 TLS 1.2 probes (refused) and 14 single-scheme TLS 1.3 probes.
        let addr = crate::utils::test_support::spawn_ml_dsa_tls13_server(35);
        let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
            .expect("target should build");

        let result = SignatureTester::new(target)
            .enumerate_signatures()
            .await
            .expect("enumeration should run");

        let supported: Vec<&str> = result
            .algorithms
            .iter()
            .filter(|algorithm| algorithm.supported)
            .map(|algorithm| algorithm.name.as_str())
            .collect();
        assert_eq!(supported, ["mldsa65"]);
        assert!(!result.inconclusive);
        assert!(result.algorithms.iter().any(|a| a.iana_value == 0x0905));
    }

    #[tokio::test]
    async fn legacy_sha1_and_sha224_schemes_are_enumerated() {
        // sslscan and testssl list SHA-1/SHA-224 signatures (github.com
        // signs with rsa_pkcs1_sha224 when offered); they were never probed.
        let addr = crate::utils::test_support::spawn_rsa_tls12_server(35, |acceptor| {
            acceptor
                .set_cipher_list("ECDHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0")
                .expect("ECDHE suite");
            acceptor
                .set_sigalgs_list("RSA+SHA1:RSA+SHA224:RSA+SHA256")
                .expect("signature algorithms");
        });
        let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
            .expect("target should build");

        let result = SignatureTester::new(target)
            .enumerate_signatures()
            .await
            .expect("enumeration should run");

        let supported: Vec<&str> = result
            .algorithms
            .iter()
            .filter(|algorithm| algorithm.supported)
            .map(|algorithm| algorithm.name.as_str())
            .collect();
        assert_eq!(
            supported,
            ["rsa_pkcs1_sha1", "rsa_pkcs1_sha224", "rsa_pkcs1_sha256"]
        );
        assert_eq!(result.algorithms.len(), 27);
    }

    #[tokio::test]
    async fn servers_with_only_unlisted_dhe_suites_are_measured() {
        // A server whose only forward-secret suite was not in the probe list
        // refused every probe and was reported as signing with nothing.
        let addr = crate::utils::test_support::spawn_rsa_tls12_server(35, |acceptor| {
            acceptor
                .set_cipher_list("DHE-RSA-CHACHA20-POLY1305")
                .expect("ChaCha20 DHE suite");
            let dh = openssl::dh::Dh::get_2048_256().expect("RFC 5114 group");
            acceptor.set_tmp_dh(&dh).expect("DH parameters");
            acceptor
                .set_sigalgs_list("RSA+SHA256")
                .expect("signature algorithms");
        });
        let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
            .expect("target should build");

        let result = SignatureTester::new(target)
            .enumerate_signatures()
            .await
            .expect("enumeration should run");

        let supported: Vec<&str> = result
            .algorithms
            .iter()
            .filter(|algorithm| algorithm.supported)
            .map(|algorithm| algorithm.name.as_str())
            .collect();
        assert_eq!(supported, ["rsa_pkcs1_sha256"]);
    }

    #[test]
    fn rsa_pkcs1_is_not_probed_over_tls13() {
        assert!(!is_tls13_scheme(0x0401));
        assert!(!is_tls13_scheme(0x0201));
        assert!(!is_tls13_scheme(0x0203));
        assert!(!is_tls13_scheme(0x0402));
        assert!(is_tls13_scheme(0x0403));
        assert!(is_tls13_scheme(0x0905));
    }

    #[tokio::test]
    async fn test_signature_enumeration_failure_has_no_supported() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let port = listener
            .local_addr()
            .expect("test listener address should exist")
            .port();
        drop(listener);

        let target = Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().expect("valid IP")],
        )
        .expect("test assertion should succeed");
        let tester = SignatureTester::new(target);

        let result = tester
            .enumerate_signatures()
            .await
            .expect("test assertion should succeed");

        assert!(result.algorithms.iter().all(|a| !a.supported));
        assert!(result.inconclusive);
    }

    #[tokio::test]
    async fn test_signature_enumeration_uses_smtp_starttls_and_marks_invalid_records_inconclusive()
    {
        use tokio::io::BufReader;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener
            .local_addr()
            .expect("test listener address should exist");

        let server = tokio::spawn(async move {
            for probe_index in 0..21 {
                let (mut socket, _) = listener
                    .accept()
                    .await
                    .expect("signature probe should connect");
                socket
                    .write_all(b"220 mail server ready\r\n")
                    .await
                    .expect("server should send SMTP greeting");

                let mut reader = BufReader::new(&mut socket);
                let mut ehlo = String::new();
                reader
                    .read_line(&mut ehlo)
                    .await
                    .expect("server should receive EHLO");
                assert!(ehlo.starts_with("EHLO "));
                reader
                    .get_mut()
                    .write_all(b"250-mail server\r\n250-STARTTLS\r\n250 ready\r\n")
                    .await
                    .expect("server should advertise STARTTLS");

                let mut starttls = String::new();
                reader
                    .read_line(&mut starttls)
                    .await
                    .expect("server should receive STARTTLS");
                assert_eq!(starttls, "STARTTLS\r\n");
                reader
                    .get_mut()
                    .write_all(b"220 begin TLS\r\n")
                    .await
                    .expect("server should begin TLS negotiation");

                let mut client_hello = [0; 512];
                let bytes_read = reader
                    .read(&mut client_hello)
                    .await
                    .expect("server should receive a TLS ClientHello");
                assert!(bytes_read > 0);
                match probe_index {
                    0 => reader
                        .get_mut()
                        .write_all(&[0x16, 0x03])
                        .await
                        .expect("server should send a truncated TLS record header"),
                    1 => reader
                        .get_mut()
                        .write_all(&[0x16, 0x03, 0x03, 0xff, 0xff])
                        .await
                        .expect("server should send an oversized TLS record header"),
                    _ => reader
                        .get_mut()
                        .write_all(&[0, 0, 0, 0, 0])
                        .await
                        .expect("server should send an invalid TLS record header"),
                }
            }
        });

        let target = Target::with_ips(
            "mail.example.test".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("test target should be valid");
        let result = SignatureTester::new(target)
            .with_starttls(
                Some(crate::starttls::StarttlsProtocol::SMTP),
                Some("mail.example.test".to_string()),
            )
            .enumerate_signatures()
            .await
            .expect("invalid TLS records should produce an inconclusive result");

        server.await.expect("SMTP fixture should finish all probes");
        assert!(
            result
                .algorithms
                .iter()
                .all(|algorithm| !algorithm.supported)
        );
        assert!(result.inconclusive);
    }

    #[tokio::test]
    async fn test_signature_enumeration_rejects_invalid_sni_as_inconclusive() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener
            .local_addr()
            .expect("test listener address should exist");

        // A 16-bit TLS vector cannot encode a hostname this large. The first
        // probe reaches ClientHello building and is rejected before any bytes
        // are sent; later probes fail to connect and remain inconclusive too.
        tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
            .expect("test target should be valid");
        let result = SignatureTester::new(target)
            .with_sni(Some("x".repeat(usize::from(u16::MAX) + 1)))
            .enumerate_signatures()
            .await
            .expect("an invalid SNI probe is reported as inconclusive");

        assert!(
            result
                .algorithms
                .iter()
                .all(|algorithm| !algorithm.supported)
        );
        assert!(result.inconclusive);
    }

    #[tokio::test]
    async fn test_signature_enumeration_requires_the_offered_scheme_in_server_key_exchange() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener
            .local_addr()
            .expect("test listener address should exist");

        // Emulates an RSA server that answers every probe, but signs its
        // ServerKeyExchange with rsa_pkcs1_sha256 whatever scheme was offered
        // (the fallback behaviour that made a ServerHello-only check report
        // ECDSA support on RSA-only servers). The flight is fragmented.
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = vec![0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let response = server_flight::tests::ecdhe_flight(0x0401);
                let _ = socket.write_all(&response[..8]).await;
                let _ = socket.flush().await;
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                let _ = socket.write_all(&response[8..]).await;
                let _ = socket.flush().await;
            }
        });

        let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
            .expect("test target should be valid");
        let result = SignatureTester::new(target)
            .enumerate_signatures()
            .await
            .expect("signature enumeration should complete");

        let supported: Vec<u16> = result
            .algorithms
            .iter()
            .filter(|algorithm| algorithm.supported)
            .map(|algorithm| algorithm.iana_value)
            .collect();
        assert_eq!(supported, vec![0x0401]);
        assert!(!result.inconclusive);
    }

    #[test]
    fn test_signature_probes_offer_suites_matching_the_certificate_type() {
        // ECDSA-certificate servers (ecc256/ecc384.badssl.com) need ECDSA
        // suites; dual-certificate servers (google.com) refuse RSA schemes
        // when ECDSA suites are also offered.
        for scheme in [0x0403, 0x0503, 0x0603, 0x0807, 0x0808] {
            assert_eq!(
                signature_probe_ciphers(scheme),
                ECDSA_SIGNATURE_PROBE_CIPHERS
            );
        }
        for scheme in [
            0x0401, 0x0501, 0x0601, 0x0804, 0x0805, 0x0806, 0x0101, 0x0201,
        ] {
            assert_eq!(signature_probe_ciphers(scheme), RSA_SIGNATURE_PROBE_CIPHERS);
        }
        for scheme in [0x0203, 0x0303] {
            assert_eq!(
                signature_probe_ciphers(scheme),
                ECDSA_SIGNATURE_PROBE_CIPHERS
            );
        }
        for scheme in [0x0202, 0x0302, 0x0402, 0x0502, 0x0602] {
            assert_eq!(signature_probe_ciphers(scheme), DSA_SIGNATURE_PROBE_CIPHERS);
        }
        assert!(
            RSA_SIGNATURE_PROBE_CIPHERS
                .iter()
                .all(|suite| !ECDSA_SIGNATURE_PROBE_CIPHERS.contains(suite))
        );
    }

    #[test]
    fn test_signature_algorithm_serde_roundtrip() {
        let alg = SignatureAlgorithm {
            name: "rsa_pkcs1_sha256".to_string(),
            iana_value: 0x0401,
            supported: true,
        };
        let json = serde_json::to_string(&alg).expect("serialize");
        let decoded: SignatureAlgorithm = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded.name, "rsa_pkcs1_sha256");
        assert_eq!(decoded.iana_value, 0x0401);
        assert!(decoded.supported);
    }

    #[test]
    fn test_starttls_configuration_is_stored() {
        let target = Target::with_ips(
            "example.com".to_string(),
            443,
            vec![std::net::IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap();

        let tester = SignatureTester::new(target)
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

    #[test]
    fn test_signature_enumeration_list_contains_expected() {
        let result = SignatureEnumerationResult {
            algorithms: vec![
                SignatureAlgorithm {
                    name: "rsa_pkcs1_sha256".to_string(),
                    iana_value: 0x0401,
                    supported: false,
                },
                SignatureAlgorithm {
                    name: "ed25519".to_string(),
                    iana_value: 0x0807,
                    supported: false,
                },
            ],
            inconclusive: false,
        };
        let names = result
            .algorithms
            .iter()
            .map(|a| a.name.as_str())
            .collect::<Vec<_>>();
        assert!(names.contains(&"rsa_pkcs1_sha256"));
        assert!(names.contains(&"ed25519"));
    }
}
