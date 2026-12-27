//! Reading the server's finite-field DH prime from a DHE-only offer.
//!
//! The ClientHello offers DHE suites only, so a server that also supports
//! ECDHE (and would prefer it) still has to answer with its DHE parameters.
//! The suites are offered by wire ID over a raw TLS 1.2 ClientHello, which
//! reaches DHE suites the vendored OpenSSL cannot offer (3DES, DES, SEED, RC4,
//! ARIA), and the prime is read from the ServerKeyExchange without completing
//! the handshake.

use super::IntoleranceTester;
use crate::Result;
use crate::constants::{
    ALERT_HANDSHAKE_FAILURE, ALERT_INSUFFICIENT_SECURITY, ALERT_PROTOCOL_VERSION,
};
use crate::protocols::Protocol;
use crate::protocols::handshake::ClientHelloBuilder;
use crate::protocols::signatures::server_flight::{
    KeyExchangeFlight, KeyExchangeParams, read_key_exchange,
};
use tokio::io::AsyncWriteExt;

/// Every finite-field DHE suite (RSA and DSS authentication), strongest first,
/// export DHE suites included.
pub(crate) const DHE_SUITES: &[u16] = &[
    0x009f, 0x009e, 0xccaa, 0xc09f, 0xc09e, 0xc0a3, 0xc0a2, 0xc053, 0xc052, 0xc07d, 0xc07c, 0x006b,
    0x0067, 0x0039, 0x0033, 0x00c4, 0x00be, 0x0088, 0x0045, 0x009a, 0x0016, 0x0015, 0x00a3, 0x00a2,
    0x006a, 0x0040, 0x0038, 0x0032, 0x0087, 0x0044, 0x0099, 0x0013, 0x0012, 0x0066, 0x0014, 0x0011,
    // Pre-standard ChaCha20 (draft) and the EXPORT1024 DSS suites.
    0xcc15, 0x0063, 0x0065,
];

/// Common primes at or below this size are weak: a precomputation against one
/// shared prime breaks every server using it (the Logjam paper's 1024-bit
/// estimate). Larger common primes, such as the RFC 7919 ffdhe groups that
/// servers are told to use, are not a weakness.
const MAX_WEAK_COMMON_PRIME_BITS: usize = 1024;

/// What the server answered to a DHE-only offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DhOffer {
    /// The server chose a DHE suite and sent this prime (uppercase hex,
    /// without leading zero bytes) of this many bits.
    Prime { hex: String, bits: usize },
    /// `handshake_failure` or `insufficient_security`: the server has no DHE
    /// suite it is willing to use.
    NoDhe,
    /// `protocol_version`: the server refuses TLS 1.2 and older, which are
    /// the only versions with DHE suites carrying a server-chosen prime.
    Tls12Refused,
    /// The answer says nothing about the prime, for this reason.
    Undetermined(&'static str),
}

/// Known shared DH primes (nmap `ssl-dh-params`, uppercase hex, one per
/// line, `#` comments).
const COMMON_PRIMES: &str = include_str!("../../../data/common-primes.txt");

/// Whether `prime` (big-endian, leading zero bytes allowed) is a known common
/// prime of at most [`MAX_WEAK_COMMON_PRIME_BITS`] bits, the shared groups
/// the Logjam paper's 1024-bit precomputation breaks for every server using
/// them.
pub(crate) fn is_weak_common_prime(prime: &[u8]) -> bool {
    let Some(first) = prime.iter().position(|byte| *byte != 0) else {
        return false;
    };
    let prime = &prime[first..];
    let bits = prime.len() * 8 - prime[0].leading_zeros() as usize;
    let hex = hex::encode_upper(prime);
    bits <= MAX_WEAK_COMMON_PRIME_BITS
        && COMMON_PRIMES
            .lines()
            .any(|line| line.trim().eq_ignore_ascii_case(&hex))
}

impl DhOffer {
    /// Whether the offer exposed a known common prime small enough to be weak.
    pub(super) fn uses_weak_common_prime(&self, common_primes: &[String]) -> bool {
        matches!(self, Self::Prime { hex, bits } if *bits <= MAX_WEAK_COMMON_PRIME_BITS && common_primes.contains(&hex.to_uppercase()))
    }
}

/// DH groups below this size are weak: SSL Labs caps the grade at B
/// (rating guide 2009j), and fails groups below 1024 bits (2009i).
pub const MIN_STRONG_DH_BITS: usize = 2048;

/// Size of the server's finite-field DH group, read from the prime it sends
/// to a DHE-only offer. Measured on every scan whose cipher enumeration
/// accepted a DHE suite, so the SSL Labs DH caps apply without the Logjam
/// check.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DhGroupSize {
    /// The smallest prime the server sent (across the probed addresses), in
    /// bits.
    Measured { bits: usize },
    /// The probe could not measure the group, for this reason.
    Undetermined { reason: String },
}

impl DhGroupSize {
    /// The worse of two measurements (two addresses, two backends): a weak
    /// group is confirmed evidence and wins; otherwise a failed measurement
    /// wins over a strong one, since the failed one could be weaker.
    pub fn worst(self, other: Self) -> Self {
        match (self, other) {
            (Self::Measured { bits: a }, Self::Measured { bits: b }) => {
                Self::Measured { bits: a.min(b) }
            }
            (weak @ Self::Measured { bits }, _) | (_, weak @ Self::Measured { bits })
                if bits < MIN_STRONG_DH_BITS =>
            {
                weak
            }
            (undetermined @ Self::Undetermined { .. }, _) | (_, undetermined) => undetermined,
        }
    }

    /// The group size behind one DHE-only offer. It is only probed after the
    /// cipher scan accepted a DHE suite, so a refusal leaves the size unknown.
    fn from_offer(offer: Result<DhOffer>) -> Self {
        let reason = match offer {
            Ok(DhOffer::Prime { bits, .. }) => return Self::Measured { bits },
            Ok(DhOffer::NoDhe) => "the server refused the DHE-only offer".to_string(),
            Ok(DhOffer::Tls12Refused) => {
                "the server refused the TLS 1.2 DHE-only offer".to_string()
            }
            Ok(DhOffer::Undetermined(reason)) => reason.to_string(),
            Err(error) => format!("the DHE-only probe failed ({})", error.observability_code()),
        };
        Self::Undetermined { reason }
    }
}

/// TLS 1.2 ClientHello offering only [`DHE_SUITES`].
fn dhe_only_client_hello(sni_hostname: Option<&str>) -> Result<Vec<u8>> {
    let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
    builder.add_ciphers(DHE_SUITES);
    builder.build_with_defaults(sni_hostname)
}

/// Classify the server flight that answered the DHE-only offer.
fn classify_flight(flight: KeyExchangeFlight) -> DhOffer {
    match flight {
        KeyExchangeFlight::KeyExchange {
            params: KeyExchangeParams::FiniteField,
            body,
            ..
        } => dh_prime(&body).map_or(
            DhOffer::Undetermined("the ServerKeyExchange is truncated"),
            |(hex, bits)| DhOffer::Prime { hex, bits },
        ),
        KeyExchangeFlight::KeyExchange { .. } | KeyExchangeFlight::NoKeyExchange => {
            DhOffer::Undetermined("the server selected a cipher suite outside the DHE-only offer")
        }
        KeyExchangeFlight::Alert(Some(ALERT_HANDSHAKE_FAILURE | ALERT_INSUFFICIENT_SECURITY)) => {
            DhOffer::NoDhe
        }
        KeyExchangeFlight::Alert(Some(ALERT_PROTOCOL_VERSION)) => DhOffer::Tls12Refused,
        KeyExchangeFlight::Alert(_) => {
            DhOffer::Undetermined("the server refused the DHE-only offer with an unexpected alert")
        }
        KeyExchangeFlight::Undetermined => DhOffer::Undetermined(
            "the server closed the connection or sent no readable ServerKeyExchange",
        ),
    }
}

/// The prime `p` of a ServerDHParams body (RFC 5246 §7.4.3) as uppercase hex
/// without leading zero bytes, and its size in bits.
fn dh_prime(body: &[u8]) -> Option<(String, usize)> {
    let len = usize::from(u16::from_be_bytes([*body.first()?, *body.get(1)?]));
    let prime = body.get(2..2 + len)?;
    let prime = &prime[prime.iter().position(|byte| *byte != 0)?..];
    let bits = prime.len() * 8 - prime[0].leading_zeros() as usize;
    Some((hex::encode_upper(prime), bits))
}

impl IntoleranceTester {
    /// Offer DHE suites only and read the prime the server sends. Connection,
    /// write and read-timeout failures are errors: the server's DHE support
    /// is then unknown.
    pub(super) async fn extract_dh_prime(&self) -> Result<DhOffer> {
        let addr = crate::utils::target_addrs::first_socket_addr(&self.target)?;
        self.extract_dh_prime_at(addr).await
    }

    /// Measure the server's DH group size at the target's address. A
    /// multi-address target is scanned once per address by the scanner,
    /// which keeps the worst group.
    pub async fn measure_dh_group(&self) -> DhGroupSize {
        let size = DhGroupSize::from_offer(self.extract_dh_prime().await);
        match &size {
            #[rustfmt::skip]
            DhGroupSize::Measured { bits } => tracing::debug!(event_name = "dh_group.measured", outcome = "measured", dh_bits = bits, "Server DH group size measured"),
            #[rustfmt::skip]
            DhGroupSize::Undetermined { reason } => tracing::warn!(event_name = "dh_group.undetermined", outcome = "inconclusive", reason = reason.as_str(), "Server DH group size could not be measured"),
        }
        size
    }

    async fn extract_dh_prime_at(&self, addr: std::net::SocketAddr) -> Result<DhOffer> {
        let sni = crate::utils::network::sni_hostname_for_target(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );
        let hello = dhe_only_client_hello(sni.as_deref())?;

        let mut stream = self.connect_probe_stream(addr).await?;
        stream.write_all(&hello).await?;
        stream.flush().await?;
        let flight = tokio::time::timeout(self.read_timeout, read_key_exchange(&mut stream))
            .await
            .map_err(|_| crate::TlsError::Timeout {
                duration: Some(self.read_timeout),
            })?;
        Ok(classify_flight(flight))
    }

    pub(super) fn load_common_primes() -> Result<Vec<String>> {
        let mut primes = Vec::new();

        for line in COMMON_PRIMES.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            primes.push(trimmed.to_uppercase());
        }

        Ok(primes)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::utils::network::Target;
    use openssl::ssl::SslVersion;
    use std::time::Duration;

    /// A loopback TLS 1.2 server with this cipher list and, when given, these
    /// DH parameters; it serves `connections` handshakes.
    pub(crate) fn spawn_tls12_server(
        cipher_list: &str,
        dh: Option<openssl::dh::Dh<openssl::pkey::Params>>,
        connections: usize,
    ) -> std::net::SocketAddr {
        use openssl::asn1::Asn1Time;
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;
        use openssl::ssl::{SslAcceptor, SslMethod};
        use openssl::x509::{X509, X509NameBuilder};

        let key = PKey::from_rsa(Rsa::generate(2048).expect("RSA key should generate"))
            .expect("private key should build");
        let mut name = X509NameBuilder::new().expect("certificate name should build");
        name.append_entry_by_text("CN", "example.test")
            .expect("certificate common name should be set");
        let name = name.build();
        let mut certificate = X509::builder().expect("certificate builder should build");
        certificate.set_version(2).expect("version");
        certificate.set_subject_name(&name).expect("subject");
        certificate.set_issuer_name(&name).expect("issuer");
        certificate.set_pubkey(&key).expect("public key");
        certificate
            .set_not_before(&Asn1Time::days_from_now(0).expect("start"))
            .expect("start time");
        certificate
            .set_not_after(&Asn1Time::days_from_now(1).expect("end"))
            .expect("end time");
        certificate
            .sign(&key, MessageDigest::sha256())
            .expect("certificate should be signed");

        let mut acceptor =
            SslAcceptor::mozilla_intermediate(SslMethod::tls()).expect("TLS acceptor should build");
        acceptor.set_private_key(&key).expect("private key");
        acceptor
            .set_certificate(&certificate.build())
            .expect("certificate");
        // Weak groups must be servable to be measured.
        acceptor.set_security_level(0);
        if let Some(dh) = dh {
            acceptor.set_tmp_dh(&dh).expect("server DH parameters");
        }
        acceptor.set_cipher_list(cipher_list).expect("cipher list");
        acceptor
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .expect("minimum TLS version");
        acceptor
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .expect("maximum TLS version");
        let acceptor = acceptor.build();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let addr = listener.local_addr().expect("bound address");
        std::thread::spawn(move || {
            for stream in listener.incoming().take(connections) {
                let Ok(stream) = stream else { continue };
                if stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .is_err()
                {
                    continue;
                }
                // The probe stops after the ServerKeyExchange, so the
                // handshake never completes; the result is irrelevant.
                drop(acceptor.accept(stream));
            }
        });
        addr
    }

    fn tester(addr: std::net::SocketAddr) -> IntoleranceTester {
        let mut tester = IntoleranceTester::new(
            Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()])
                .expect("loopback target should be valid"),
        );
        tester.read_timeout = Duration::from_secs(2);
        tester
    }

    fn rfc5114_1024_prime() -> String {
        openssl::dh::Dh::get_1024_160()
            .expect("RFC 5114 group should load")
            .prime_p()
            .to_hex_str()
            .expect("prime should encode")
            .to_uppercase()
    }

    #[tokio::test]
    async fn reads_the_dhe_prime_of_a_server_that_prefers_ecdhe() {
        // The server's own preference puts ECDHE first; the DHE-only offer
        // must still reach its weak common DHE prime.
        let addr = spawn_tls12_server(
            "ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0",
            Some(openssl::dh::Dh::get_1024_160().expect("RFC 5114 group")),
            1,
        );

        let offer = tester(addr)
            .extract_dh_prime()
            .await
            .expect("probe should complete");

        assert_eq!(
            offer,
            DhOffer::Prime {
                hex: rfc5114_1024_prime(),
                bits: 1024
            }
        );
        let common = IntoleranceTester::load_common_primes().expect("common primes load");
        assert!(offer.uses_weak_common_prime(&common));
    }

    #[tokio::test]
    async fn a_server_without_dhe_refuses_the_offer() {
        let addr = spawn_tls12_server("ECDHE-RSA-AES128-GCM-SHA256", None, 1);

        assert_eq!(
            tester(addr)
                .extract_dh_prime()
                .await
                .expect("probe should complete"),
            DhOffer::NoDhe
        );
    }

    #[tokio::test]
    async fn an_unreachable_server_is_an_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let addr = listener.local_addr().expect("bound address");
        drop(listener);

        assert!(tester(addr).extract_dh_prime().await.is_err());
        let no_address = IntoleranceTester::new(Target {
            hostname: "example.test".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        });
        assert!(matches!(
            no_address.extract_dh_prime().await,
            Err(crate::TlsError::NoSocketAddresses)
        ));
    }

    #[tokio::test]
    async fn a_silent_server_times_out() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("bound address");
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("client should connect");
            tokio::time::sleep(Duration::from_millis(200)).await;
            drop(socket);
        });
        let mut tester = tester(addr);
        tester.read_timeout = Duration::from_millis(20);

        assert!(matches!(
            tester.extract_dh_prime().await,
            Err(crate::TlsError::Timeout { .. })
        ));
        server.abort();
    }

    #[test]
    fn the_hello_offers_dhe_suites_only() {
        let hello = dhe_only_client_hello(Some("example.test")).expect("hello should build");
        assert_eq!(
            crate::vulnerabilities::test_support::offered_cipher_suites(&hello),
            DHE_SUITES
        );
    }

    #[test]
    fn flights_are_classified() {
        let mut body = vec![0x00, 0x03, 0x00, 0x0a, 0xbc, 0x00, 0x01, 0x02];
        assert_eq!(
            classify_flight(KeyExchangeFlight::KeyExchange {
                suite: 0x009e,
                params: KeyExchangeParams::FiniteField,
                body: body.clone()
            }),
            DhOffer::Prime {
                hex: "0ABC".to_string(),
                bits: 12
            }
        );
        body.truncate(3);
        for flight in [
            KeyExchangeFlight::KeyExchange {
                suite: 0x009e,
                params: KeyExchangeParams::FiniteField,
                body: body.clone(),
            },
            KeyExchangeFlight::KeyExchange {
                suite: 0x009e,
                params: KeyExchangeParams::FiniteField,
                body: vec![0x00, 0x01, 0x00],
            },
            KeyExchangeFlight::KeyExchange {
                suite: 0xc02f,
                params: KeyExchangeParams::Ecdh,
                body: body.clone(),
            },
            KeyExchangeFlight::NoKeyExchange,
            KeyExchangeFlight::Alert(Some(80)),
            KeyExchangeFlight::Alert(None),
            KeyExchangeFlight::Undetermined,
        ] {
            assert!(
                matches!(classify_flight(flight.clone()), DhOffer::Undetermined(_)),
                "{flight:?}"
            );
        }
        assert_eq!(
            classify_flight(KeyExchangeFlight::Alert(Some(40))),
            DhOffer::NoDhe
        );
        assert_eq!(
            classify_flight(KeyExchangeFlight::Alert(Some(71))),
            DhOffer::NoDhe
        );
        assert_eq!(
            classify_flight(KeyExchangeFlight::Alert(Some(70))),
            DhOffer::Tls12Refused
        );
    }

    #[tokio::test]
    async fn the_dh_group_size_is_measured_or_reported_undetermined() {
        let addr = spawn_tls12_server(
            "DHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0",
            Some(openssl::dh::Dh::get_2048_256().expect("RFC 5114 group")),
            1,
        );
        assert_eq!(
            tester(addr).measure_dh_group().await,
            DhGroupSize::Measured { bits: 2048 }
        );

        // A server without DHE, then an unreachable one: unknown size.
        let addr = spawn_tls12_server("ECDHE-RSA-AES128-GCM-SHA256", None, 1);
        assert_eq!(
            tester(addr).measure_dh_group().await,
            DhGroupSize::Undetermined {
                reason: "the server refused the DHE-only offer".to_string()
            }
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let closed = listener.local_addr().expect("bound address");
        drop(listener);
        let DhGroupSize::Undetermined { reason } = tester(closed).measure_dh_group().await else {
            panic!("an unreachable server has no measured group");
        };
        assert!(
            reason.starts_with("the DHE-only probe failed ("),
            "{reason}"
        );
    }

    #[test]
    fn offers_map_to_group_sizes() {
        let undetermined = |reason: &str| DhGroupSize::Undetermined {
            reason: reason.to_string(),
        };
        assert_eq!(
            DhGroupSize::from_offer(Ok(DhOffer::Prime {
                hex: "AB".to_string(),
                bits: 1024
            })),
            DhGroupSize::Measured { bits: 1024 }
        );
        assert_eq!(
            DhGroupSize::from_offer(Ok(DhOffer::Tls12Refused)),
            undetermined("the server refused the TLS 1.2 DHE-only offer")
        );
        assert_eq!(
            DhGroupSize::from_offer(Ok(DhOffer::Undetermined("truncated"))),
            undetermined("truncated")
        );
    }

    #[test]
    fn the_worst_of_two_sizes_keeps_confirmed_weakness() {
        let measured = |bits| DhGroupSize::Measured { bits };
        let unknown = || DhGroupSize::Undetermined {
            reason: "timeout".to_string(),
        };
        assert_eq!(measured(2048).worst(measured(1024)), measured(1024));
        assert_eq!(measured(4096).worst(measured(2048)), measured(2048));
        // A weak group is evidence even if another address failed.
        assert_eq!(measured(1024).worst(unknown()), measured(1024));
        assert_eq!(unknown().worst(measured(512)), measured(512));
        // A strong group does not vouch for an address that failed.
        assert_eq!(measured(2048).worst(unknown()), unknown());
        assert_eq!(unknown().worst(measured(2048)), unknown());
        assert_eq!(unknown().worst(unknown()), unknown());
    }

    #[test]
    fn weak_common_primes_are_the_known_groups_of_1024_bits_or_less() {
        let prime = |name: &str| {
            let lines: Vec<&str> = COMMON_PRIMES.lines().collect();
            let at = lines
                .iter()
                .position(|line| line.contains(name))
                .expect("named prime");
            hex::decode(lines[at + 1].trim()).expect("hex prime")
        };
        // RFC 2409 Oakley group 2 (1024 bits), with a leading zero byte as a
        // DER INTEGER carries it.
        let mut oakley2 = vec![0];
        oakley2.extend(prime("\"RFC2409/Oakley Group 2\""));
        assert!(is_weak_common_prime(&oakley2));
        // RFC 3526 group 14 (2048 bits) is common but not weak.
        assert!(!is_weak_common_prime(&prime("\"RFC3526/Oakley Group 14\"")));
        // A prime of no list, and no prime at all.
        assert!(!is_weak_common_prime(&[0xc3; 128]));
        assert!(!is_weak_common_prime(&[0, 0]));
    }

    #[test]
    fn group_sizes_serialize_with_a_status_tag() {
        assert_eq!(
            serde_json::to_value(DhGroupSize::Measured { bits: 1024 }).unwrap(),
            serde_json::json!({ "status": "measured", "bits": 1024 })
        );
        assert_eq!(
            serde_json::to_value(DhGroupSize::Undetermined {
                reason: "timeout".to_string()
            })
            .unwrap(),
            serde_json::json!({ "status": "undetermined", "reason": "timeout" })
        );
    }

    #[test]
    fn only_small_common_primes_are_weak() {
        let common = vec!["ABCD".to_string()];
        let prime = |hex: &str, bits| DhOffer::Prime {
            hex: hex.to_string(),
            bits,
        };
        assert!(prime("abcd", 1024).uses_weak_common_prime(&common));
        assert!(!prime("ABCD", 2048).uses_weak_common_prime(&common));
        assert!(!prime("1234", 512).uses_weak_common_prime(&common));
        assert!(!DhOffer::NoDhe.uses_weak_common_prime(&common));
    }
}
