// LOGJAM Vulnerability Test
// CVE-2015-4000
//
// LOGJAM allows attackers to downgrade TLS connections to use weak 512-bit
// Diffie-Hellman parameters, making it possible to break the encryption through
// precomputation attacks. A server is vulnerable when it accepts export DHE,
// sends a group below 1024 bits or a known common prime of 1024 bits or less
// (see `LogjamTestResult`); other groups below 2048 bits are weak DH only.

use super::cipher_probe::{CipherProbeOptions, CipherProbeStatus, probe_cipher_suite};
use crate::Result;
use crate::constants::TLS_HANDSHAKE_TIMEOUT;
use crate::protocols::Protocol;
use crate::utils::network::Target;
use std::{future::Future, pin::Pin, time::Duration};

mod legacy_dhe;
mod result;

pub use result::LogjamTestResult;
use result::{LogjamProbeStatus, WeakDhStatus};

type CipherProbeFuture<'a> = Pin<Box<dyn Future<Output = CipherProbeStatus> + Send + 'a>>;
// The probe hook is a plain function pointer (not a generic closure) so
// production and test probes share one compiled copy of the probe loop.
type ExportDhProbe = for<'a> fn(&'a LogjamTester, u16) -> CipherProbeFuture<'a>;
type Ssl3MinimumSetter = fn(&mut openssl::ssl::SslConnectorBuilder) -> bool;

/// LOGJAM vulnerability tester
pub struct LogjamTester {
    target: Target,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_server_mode: bool,
    starttls_hostname: Option<String>,
    sni_hostname: Option<String>,
    /// Versions the protocol scan found refused; an unanswered probe in
    /// one of them is a refusal.
    refused_protocols: Vec<Protocol>,
}

/// Minimum DH parameter size (bits) considered secure. Groups below this are
/// weak per current guidance (NIST SP 800-57 deprecates <2048-bit DH), and the
/// probe reports their size and whether they are a common prime.
const MIN_SECURE_DH_BITS: u32 = 2048;

/// Export-grade DH cipher suites (IANA wire IDs). They are probed by
/// cipher-suite ID over a raw ClientHello because the vendored OpenSSL build is
/// compiled without export ciphers, so `set_cipher_list` cannot offer them — an
/// OpenSSL probe would always report them unsupported regardless of the server
/// (a false negative for LOGJAM).
const EXPORT_DH_CIPHER_SUITES: &[u16] = &[0x0014, 0x0011, 0x0063, 0x0065];

/// Upper bound on the server flight read by the legacy DHE probe.
const LEGACY_DHE_FLIGHT_LIMIT: usize = 64 * 1024;

/// Per-read timeout of the legacy DHE probe.
const LEGACY_DHE_READ_TIMEOUT: Duration = Duration::from_secs(3);

/// Protocol versions under which export DH suites were historically offered.
const EXPORT_DH_PROBE_PROTOCOLS: &[Protocol] = &[Protocol::TLS10, Protocol::SSLv3];

/// The server's ephemeral key: whether it is finite-field DH, its size in
/// bits, and whether its prime is a known common prime of 1024 bits or less.
#[derive(Debug, Clone, Copy)]
struct PeerDhKey {
    is_dh: bool,
    bits: u32,
    common_prime: bool,
}

fn classify_peer_dh_key(key: PeerDhKey) -> WeakDhStatus {
    if key.is_dh && key.bits < MIN_SECURE_DH_BITS {
        WeakDhStatus::Weak {
            bits: key.bits,
            common_prime: key.common_prime,
        }
    } else {
        WeakDhStatus::Strong
    }
}

fn classify_peer_dh_key_result(key: Option<PeerDhKey>) -> WeakDhStatus {
    key.map_or(WeakDhStatus::Inconclusive, classify_peer_dh_key)
}

fn classify_dh_handshake_error(error: &str) -> WeakDhStatus {
    // OpenSSL rejects small groups either at the security-level check ("dh key
    // too small") or, below its hard 512-bit floor, while validating the
    // server's parameters ("modulus too small", e.g. a 480-bit group).
    if error.contains("dh key too small") || error.contains("modulus too small") {
        WeakDhStatus::Weak {
            bits: 0,
            common_prime: false,
        }
    } else if !crate::utils::network::is_transport_anomaly_error(error)
        && error.to_ascii_lowercase().contains("alert")
    {
        // The server answered the DHE-only offer with a TLS alert: it refuses
        // finite-field DHE, so no weak DH group can be negotiated.
        WeakDhStatus::Strong
    } else {
        WeakDhStatus::Inconclusive
    }
}

fn record_export_probe_status(status: CipherProbeStatus, inconclusive: &mut bool) -> bool {
    match status {
        CipherProbeStatus::Supported => true,
        CipherProbeStatus::NotSupported => false,
        CipherProbeStatus::Inconclusive => {
            *inconclusive = true;
            false
        }
    }
}

/// Whether the local OpenSSL build can offer `cipher` at all.
fn locally_offerable(cipher: &str) -> bool {
    let offerable = openssl::ssl::SslContext::builder(openssl::ssl::SslMethod::tls())
        .and_then(|mut builder| builder.set_cipher_list(cipher))
        .is_ok();
    if !offerable {
        #[rustfmt::skip]
        tracing::debug!(event_name = "vulnerability.logjam.cipher_skipped", cipher, reason = "unavailable_in_local_tls_library", outcome = "skipped", "DHE suite unavailable locally; not probed");
    }
    offerable
}

/// OpenSSL name of a DHE suite measured over the raw handshake (its IANA
/// name when OpenSSL has none), or its wire ID when the cipher database does
/// not know it.
fn suite_name(suite: u16) -> Result<String> {
    let db = crate::data::cipher_mapping::cipher_db()?;
    Ok(db.get_by_hexcode_ref(&format!("{suite:04x}")).map_or_else(
        || format!("0x{suite:04X}"),
        |cipher| {
            if cipher.openssl_name == "-" {
                cipher.iana_name.clone()
            } else {
                cipher.openssl_name.clone()
            }
        },
    ))
}

fn record_dhe_cipher_probe(
    status: LogjamProbeStatus,
    cipher: &str,
    supported: &mut Vec<String>,
    inconclusive: &mut bool,
) {
    match status {
        LogjamProbeStatus::Supported => supported.push(cipher.to_string()),
        LogjamProbeStatus::NotSupported => {}
        LogjamProbeStatus::Inconclusive => *inconclusive = true,
    }
}

impl LogjamTester {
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

    /// Configure STARTTLS negotiation before each LOGJAM probe.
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

    fn probe_addr(&self) -> Result<std::net::SocketAddr> {
        crate::utils::target_addrs::first_socket_addr(&self.target)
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

    /// Test for LOGJAM vulnerability
    pub async fn test(&self) -> Result<LogjamTestResult> {
        let (export_dh, export_inconclusive) = self.test_export_dh().await?;
        let (weak_dh, raw_dhe_suite) = self.test_weak_dh_params().await?;
        let (mut dhe_ciphers, dhe_inconclusive) = self.test_dhe_ciphers().await?;
        // A suite measured over the raw handshake is DHE support the OpenSSL
        // probes cannot see (legacy suites, an SSL 3.0-only server).
        if let Some(suite) = raw_dhe_suite.filter(|suite| !dhe_ciphers.contains(suite)) {
            dhe_ciphers.push(suite);
        }

        Ok(LogjamTestResult::from_probe_results(
            export_dh,
            export_inconclusive,
            weak_dh,
            dhe_ciphers,
            dhe_inconclusive,
        ))
    }

    /// Test for export-grade DH cipher support.
    ///
    /// Returns `(supported, inconclusive)`. Export suites are probed by their
    /// wire cipher-suite ID over a raw ClientHello rather than via OpenSSL,
    /// because the vendored OpenSSL build cannot offer export ciphers.
    async fn test_export_dh(&self) -> Result<(bool, bool)> {
        self.test_export_dh_with(|tester, hexcode| {
            Box::pin(probe_cipher_suite(
                &tester.target,
                hexcode,
                EXPORT_DH_PROBE_PROTOCOLS,
                CipherProbeOptions {
                    starttls: tester.starttls,
                    sni_override: tester.sni_hostname.as_deref(),
                    starttls_hostname: tester.starttls_hostname.as_deref(),
                    starttls_server_mode: tester.starttls_server_mode,
                    refused_protocols: &tester.refused_protocols,
                },
            ))
        })
        .await
    }

    async fn test_export_dh_with(&self, probe: ExportDhProbe) -> Result<(bool, bool)> {
        let mut inconclusive = false;
        for &hexcode in EXPORT_DH_CIPHER_SUITES {
            match probe(self, hexcode).await {
                status if record_export_probe_status(status, &mut inconclusive) => {
                    return Ok((true, false));
                }
                _ => {}
            }
        }

        Ok((false, inconclusive))
    }

    /// Test for weak DH parameters
    ///
    /// Performance optimization: Wraps blocking OpenSSL operations in spawn_blocking
    /// to prevent blocking the async runtime.
    /// Also returns the DHE suite the raw-handshake fallback measured, if any.
    async fn test_weak_dh_params(&self) -> Result<(WeakDhStatus, Option<String>)> {
        self.test_weak_dh_params_addr(self.probe_addr()?).await
    }

    async fn test_weak_dh_params_addr(
        &self,
        addr: std::net::SocketAddr,
    ) -> Result<(WeakDhStatus, Option<String>)> {
        use openssl::pkey::Id;
        use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};

        let stream = match self.starttls_connect(addr, TLS_HANDSHAKE_TIMEOUT).await {
            Ok(s) => s,
            Err(_) => return Ok((WeakDhStatus::Inconclusive, None)),
        };

        let std_stream =
            crate::utils::network::into_blocking_std_stream(stream, TLS_HANDSHAKE_TIMEOUT)?;
        let (hostname, use_sni) = crate::utils::network::openssl_hostname_and_sni(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );

        // Wrap blocking SSL operations in spawn_blocking
        let task = crate::utils::task::spawn_blocking_with_current_span(
            move || -> crate::Result<(WeakDhStatus, bool)> {
                let mut builder = SslConnector::builder(SslMethod::tls())?;
                // Certificate validity is irrelevant to the negotiated DH parameter
                // size; a verifying connector would false-negative (report Strong) on
                // bad-cert hosts by failing the handshake at cert validation.
                builder.set_verify(SslVerifyMode::NONE);

                // A security scanner must be able to *measure* weak DH parameters.
                // OpenSSL's default security level rejects sub-2048-bit DH groups
                // during the handshake, so a weak-DH server would fail to connect and
                // be mis-reported as Strong (the weaker the group, the more likely the
                // rejection — a backwards false negative). Drop the security level so
                // the weak parameters are negotiated and measurable via peer_tmp_key().
                builder.set_security_level(0);
                crate::utils::legacy_openssl::accept_servers_without_secure_renegotiation(
                    &mut builder,
                );

                // Set DHE ciphers only
                builder.set_cipher_list("DHE:EDH:!aNULL:!eNULL")?;
                // DHE cipher lists do not constrain TLS 1.3. Limit the probe to
                // TLS <= 1.2 so peer_tmp_key() measures finite-field DH.
                builder.set_max_proto_version(Some(SslVersion::TLS1_2))?;

                let connector = builder.build();
                match connector
                    .configure()?
                    .use_server_name_indication(use_sni)
                    .connect(&hostname, std_stream)
                {
                    Ok(ssl_stream) => {
                        let peer_key =
                            ssl_stream
                                .ssl()
                                .peer_tmp_key()
                                .ok()
                                .map(|tmp_key| PeerDhKey {
                                    is_dh: tmp_key.id() == Id::DH,
                                    bits: tmp_key.bits(),
                                    common_prime: tmp_key.dh().is_ok_and(|dh| {
                                        crate::protocols::intolerance::is_weak_common_prime(
                                            &dh.prime_p().to_vec(),
                                        )
                                    }),
                                });
                        Ok((classify_peer_dh_key_result(peer_key), false))
                    }
                    // OpenSSL may refuse DH moduli below its hard minimum even at
                    // security level 0. That refusal is evidence of weak DH.
                    Err(error) => Ok((classify_dh_handshake_error(&error.to_string()), true)),
                }
            },
        );
        let (result, refused) =
            crate::utils::task::await_blocking_task(task, "Spawn blocking failed").await?;

        if refused && !result.is_weak() {
            // The server refused every DHE suite the local OpenSSL can offer
            // (its DHE suites may be legacy ones: 3DES, DES, SEED, RC4,
            // export), or the handshake failed without a verdict, as against
            // an SSL 3.0-only server, whose ServerHello the local OpenSSL
            // refuses.
            return self.legacy_dhe_status(addr, result).await;
        }
        Ok((result, None))
    }

    /// DH strength behind every DHE suite, measured over a raw handshake, and
    /// the suite measured. An offer the server refuses with an alert is
    /// `Strong` (no DHE suite to negotiate); an unreadable answer keeps
    /// `unmeasured`, the verdict of the OpenSSL probe; a probe that could not
    /// be sent (connect, STARTTLS or write failure) or that the server reset
    /// never saw the suites, so the verdict is `Inconclusive`.
    async fn legacy_dhe_status(
        &self,
        addr: std::net::SocketAddr,
        unmeasured: WeakDhStatus,
    ) -> Result<(WeakDhStatus, Option<String>)> {
        let flight = match self.legacy_dhe_flight(addr).await {
            Ok(flight) => legacy_dhe::parse_flight(&flight),
            Err(error) => {
                #[rustfmt::skip]
                tracing::warn!(event_name = "vulnerability.logjam.legacy_dhe_probe", outcome = "failed", error_type = "transport", error_code = error.observability_code(), error = %error, "Legacy DHE suite probe failed; weak DH verdict is inconclusive");
                return Ok((WeakDhStatus::Inconclusive, None));
            }
        };
        #[rustfmt::skip]
        tracing::debug!(event_name = "vulnerability.logjam.legacy_dhe_probe", dh_bits = flight.dh_bits, cipher_suite = flight.suite, outcome = if flight.dh_bits.is_some() { "measured" } else if flight.alert { "refused" } else { "not_negotiated" }, "Legacy DHE suite probe completed");
        Ok(match flight.dh_bits {
            Some(bits) => (
                classify_peer_dh_key(PeerDhKey {
                    is_dh: true,
                    bits,
                    common_prime: flight.common_prime,
                }),
                flight.suite.map(suite_name).transpose()?,
            ),
            None if flight.alert => (WeakDhStatus::Strong, None),
            None => (unmeasured, None),
        })
    }

    /// A reset hello is sent again while the backend throttles (see
    /// `crate::utils::backend_pacer`); a reset it keeps is an error, not an
    /// empty flight read as a refusal.
    async fn legacy_dhe_flight(&self, addr: std::net::SocketAddr) -> Result<Vec<u8>> {
        crate::utils::backend_pacer::retry_resets(
            addr,
            crate::utils::backend_pacer::error_run,
            || self.legacy_dhe_flight_once(addr),
        )
        .await
    }

    async fn legacy_dhe_flight_once(&self, addr: std::net::SocketAddr) -> Result<Vec<u8>> {
        use tokio::io::AsyncWriteExt;

        let mut stream = self.starttls_connect(addr, TLS_HANDSHAKE_TIMEOUT).await?;
        let sni = crate::utils::network::sni_hostname_for_target(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );
        stream
            .write_all(&legacy_dhe::client_hello(sni.as_deref())?)
            .await?;
        let mut flight = vec![0; LEGACY_DHE_FLIGHT_LIMIT];
        let read = super::handshake_read::read_flight_or_reset(
            &mut stream,
            &mut flight,
            LEGACY_DHE_READ_TIMEOUT,
        )
        .await?;
        flight.truncate(read);
        Ok(flight)
    }

    /// Test for DHE cipher support
    async fn test_dhe_ciphers(&self) -> Result<(Vec<String>, bool)> {
        let mut supported = Vec::new();
        let mut inconclusive = false;

        let dhe_ciphers = vec![
            "DHE-RSA-AES256-GCM-SHA384",
            "DHE-RSA-AES128-GCM-SHA256",
            "DHE-RSA-AES256-SHA256",
            "DHE-RSA-AES128-SHA256",
            "DHE-RSA-AES256-SHA",
            "DHE-RSA-AES128-SHA",
            "DHE-RSA-CAMELLIA256-SHA",
            "DHE-RSA-CAMELLIA128-SHA",
            "DHE-DSS-AES256-GCM-SHA384",
            "DHE-DSS-AES128-GCM-SHA256",
            "DHE-DSS-AES256-SHA256",
            "DHE-DSS-AES128-SHA256",
            "DHE-DSS-AES256-SHA",
            "DHE-DSS-AES128-SHA",
        ];

        // Suites the local TLS library cannot offer (e.g. Camellia in builds
        // compiled without it) yield no evidence about the server; probing them
        // only failed locally and turned every LOGJAM verdict inconclusive.
        for cipher in dhe_ciphers
            .into_iter()
            .filter(|cipher| locally_offerable(cipher))
        {
            record_dhe_cipher_probe(
                self.test_cipher(cipher).await?,
                cipher,
                &mut supported,
                &mut inconclusive,
            );
        }

        Ok((supported, inconclusive))
    }

    /// Test if a specific cipher is supported
    ///
    /// Performance optimization: Wraps blocking OpenSSL operations in spawn_blocking
    async fn test_cipher(&self, cipher: &str) -> Result<LogjamProbeStatus> {
        self.test_cipher_addr(self.probe_addr()?, cipher).await
    }

    async fn test_cipher_addr(
        &self,
        addr: std::net::SocketAddr,
        cipher: &str,
    ) -> Result<LogjamProbeStatus> {
        use openssl::ssl::SslVersion;

        self.test_cipher_addr_with_ssl3_setter(addr, cipher, |builder| {
            builder
                .set_min_proto_version(Some(SslVersion::SSL3))
                .is_err()
        })
        .await
    }

    async fn test_cipher_addr_with_ssl3_setter(
        &self,
        addr: std::net::SocketAddr,
        cipher: &str,
        set_ssl3_minimum: Ssl3MinimumSetter,
    ) -> Result<LogjamProbeStatus> {
        use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};

        let cipher = cipher.to_string();

        let handshake_timeout = Duration::from_secs(3);
        let stream = match self.starttls_connect(addr, handshake_timeout).await {
            Ok(s) => s,
            Err(_) => return Ok(LogjamProbeStatus::Inconclusive),
        };

        let std_stream =
            crate::utils::network::into_blocking_std_stream(stream, handshake_timeout)?;
        let (hostname, use_sni) = crate::utils::network::openssl_hostname_and_sni(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );

        // Wrap blocking SSL operations in spawn_blocking
        let task = crate::utils::task::spawn_blocking_with_current_span(
            move || -> Result<LogjamProbeStatus> {
                let mut builder = SslConnector::builder(SslMethod::tls())?;
                // Certificate validity is irrelevant to export-DHE cipher support;
                // without this a bad-cert host would false-negative.
                builder.set_verify(SslVerifyMode::NONE);
                // Negotiate weak DHE groups too (see test_weak_dh_params): the
                // default security level would otherwise reject them and hide a
                // weak-DH server's DHE support.
                builder.set_security_level(0);
                crate::utils::legacy_openssl::accept_servers_without_secure_renegotiation(
                    &mut builder,
                );

                // Allow SSL 3.0 for export ciphers
                if cipher.starts_with("EXP") && set_ssl3_minimum(&mut builder) {
                    return Ok(LogjamProbeStatus::Inconclusive);
                }

                // Try to set the specific cipher
                match builder.set_cipher_list(&cipher) {
                    Ok(_) => {
                        // set_cipher_list does not apply to TLS 1.3 ciphersuites.
                        // Keep per-DHE probes on TLS <= 1.2.
                        builder.set_max_proto_version(Some(SslVersion::TLS1_2))?;
                        let connector = builder.build();
                        match connector
                            .configure()?
                            .use_server_name_indication(use_sni)
                            .connect(&hostname, std_stream)
                        {
                            Ok(_) => Ok(LogjamProbeStatus::Supported),
                            Err(e) => {
                                if crate::utils::network::is_transport_anomaly_error(&e.to_string())
                                {
                                    Ok(LogjamProbeStatus::Inconclusive)
                                } else {
                                    Ok(LogjamProbeStatus::NotSupported)
                                }
                            }
                        }
                    }
                    Err(_) => Ok(LogjamProbeStatus::Inconclusive),
                }
            },
        );
        let result = crate::utils::task::await_blocking_task(task, "Spawn blocking failed").await?;

        Ok(result)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::vulnerabilities::test_support::{localhost_target, spawn_dummy_server};
    use std::net::TcpListener as StdTcpListener;

    fn local_dhe_acceptor() -> openssl::ssl::SslAcceptor {
        local_tls12_acceptor("DHE-RSA-AES128-SHA:@SECLEVEL=0")
    }

    fn local_tls12_acceptor(cipher_list: &str) -> openssl::ssl::SslAcceptor {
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
        acceptor.set_security_level(0);
        acceptor
            .set_tmp_dh(&openssl::dh::Dh::get_2048_256().unwrap())
            .unwrap();
        acceptor.set_cipher_list(cipher_list).unwrap();
        acceptor
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        acceptor
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        acceptor.build()
    }

    fn logjam_result(
        vulnerable: bool,
        export_dh_supported: bool,
        details: &str,
    ) -> LogjamTestResult {
        LogjamTestResult {
            vulnerable,
            inconclusive: false,
            export_dh_supported,
            weak_dh_params: false,
            weak_dh_bits: None,
            common_prime: false,
            dhe_ciphers: vec![],
            details: details.to_string(),
        }
    }

    #[test]
    fn test_logjam_result_not_vulnerable() {
        let result = logjam_result(false, false, "Not vulnerable");
        assert!(!result.vulnerable);
        assert!(!result.export_dh_supported);
        assert!(!result.weak_dh_params);
    }

    #[test]
    fn test_logjam_result_vulnerable() {
        let result = logjam_result(true, true, "Vulnerable");
        assert!(result.vulnerable);
        assert!(result.export_dh_supported);
    }

    #[test]
    fn test_logjam_result_debug_contains_details() {
        let result = logjam_result(false, false, "Not vulnerable - DHE not supported");

        let debug = format!("{:?}", result);
        assert!(debug.contains("Not vulnerable"));
    }

    #[test]
    fn test_logjam_result_details_export_grade() {
        let result = logjam_result(
            true,
            true,
            "Vulnerable to LOGJAM (CVE-2015-4000): Export-grade DH supported",
        );
        assert!(result.vulnerable);
        assert!(result.details.contains("Export-grade"));
    }

    #[test]
    fn peer_dh_key_classification_distinguishes_weak_strong_and_missing_keys() {
        assert_eq!(
            classify_peer_dh_key_result(Some(PeerDhKey {
                is_dh: true,
                bits: 1024,
                common_prime: false
            })),
            WeakDhStatus::Weak {
                bits: 1024,
                common_prime: false
            }
        );
        assert_eq!(
            classify_peer_dh_key_result(Some(PeerDhKey {
                is_dh: true,
                bits: MIN_SECURE_DH_BITS,
                common_prime: false
            })),
            WeakDhStatus::Strong
        );
        assert_eq!(
            classify_peer_dh_key_result(Some(PeerDhKey {
                is_dh: false,
                bits: 0,
                common_prime: false
            })),
            WeakDhStatus::Strong
        );
        assert_eq!(
            classify_peer_dh_key_result(None),
            WeakDhStatus::Inconclusive
        );
    }

    #[test]
    fn dh_handshake_classification_only_treats_too_small_keys_as_weak() {
        assert_eq!(
            classify_dh_handshake_error("dh key too small"),
            WeakDhStatus::Weak {
                bits: 0,
                common_prime: false
            }
        );
        assert_eq!(
            classify_dh_handshake_error("unexpected handshake failure"),
            WeakDhStatus::Inconclusive
        );
        assert_eq!(
            classify_dh_handshake_error("unexpected eof while reading; ssl/tls alert"),
            WeakDhStatus::Inconclusive
        );
    }

    #[test]
    fn dh_modulus_below_openssl_floor_is_weak() {
        assert_eq!(
            classify_dh_handshake_error(
                "error:0280007E:Diffie-Hellman routines:DH_check_params_ex:modulus too small:crypto/dh/dh_check.c:41:, error:0A000066:SSL routines:tls_process_ske_dhe:bad dh value"
            ),
            WeakDhStatus::Weak {
                bits: 0,
                common_prime: false
            }
        );
    }

    #[test]
    fn dh_handshake_alert_means_dhe_is_refused_not_inconclusive() {
        // A non-DHE server rejects the DHE-only offer with handshake_failure;
        // that is a definitive "no weak DH", not an inconclusive probe.
        assert_eq!(
            classify_dh_handshake_error(
                "error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure"
            ),
            WeakDhStatus::Strong
        );
    }

    #[test]
    fn logjam_probe_aggregation_preserves_supported_and_inconclusive_outcomes() {
        let mut export_inconclusive = false;
        assert!(!record_export_probe_status(
            CipherProbeStatus::NotSupported,
            &mut export_inconclusive
        ));
        assert!(!export_inconclusive);
        assert!(!record_export_probe_status(
            CipherProbeStatus::Inconclusive,
            &mut export_inconclusive
        ));
        assert!(export_inconclusive);
        assert!(record_export_probe_status(
            CipherProbeStatus::Supported,
            &mut export_inconclusive
        ));

        let mut supported = Vec::new();
        let mut dhe_inconclusive = false;
        record_dhe_cipher_probe(
            LogjamProbeStatus::Supported,
            "DHE-RSA-AES128-SHA",
            &mut supported,
            &mut dhe_inconclusive,
        );
        record_dhe_cipher_probe(
            LogjamProbeStatus::NotSupported,
            "DHE-RSA-AES256-SHA",
            &mut supported,
            &mut dhe_inconclusive,
        );
        record_dhe_cipher_probe(
            LogjamProbeStatus::Inconclusive,
            "DHE-RSA-AES256-GCM-SHA384",
            &mut supported,
            &mut dhe_inconclusive,
        );
        assert_eq!(supported, ["DHE-RSA-AES128-SHA"]);
        assert!(dhe_inconclusive);
    }

    #[tokio::test]
    async fn supported_export_probe_stops_after_the_first_cipher_suite() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static CALLS: AtomicUsize = AtomicUsize::new(0);

        let tester = LogjamTester::new(localhost_target(443));

        assert_eq!(
            tester
                .test_export_dh_with(|_, _| {
                    CALLS.fetch_add(1, Ordering::SeqCst);
                    Box::pin(async { CipherProbeStatus::Supported })
                })
                .await
                .unwrap(),
            (true, false)
        );
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_logjam_not_vulnerable_on_dummy_server() {
        let addr = spawn_dummy_server(30).await;
        let target = localhost_target(addr.port());

        let tester = LogjamTester::new(target);
        let result = tester.test().await.unwrap();
        assert!(!result.vulnerable);
    }

    #[tokio::test]
    async fn test_logjam_inactive_target_is_inconclusive() {
        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let target = localhost_target(port);

        let tester = LogjamTester::new(target);
        let result = tester.test().await.unwrap();
        assert!(!result.vulnerable);
        assert!(result.inconclusive);
        assert!(
            result.details.to_ascii_lowercase().contains("inconclusive"),
            "inactive target must not be reported as a clean LOGJAM pass: {}",
            result.details
        );
    }

    #[tokio::test]
    async fn test_logjam_local_cipher_setup_failure_is_inconclusive() {
        let addr = spawn_dummy_server(1).await;
        let target = localhost_target(addr.port());

        let tester = LogjamTester::new(target);
        let result = tester.test_cipher("not-a-real-cipher").await.unwrap();

        assert_eq!(result, LogjamProbeStatus::Inconclusive);
    }

    #[tokio::test]
    async fn dhe_probe_reaches_a_server_without_secure_renegotiation() {
        // The handshake must get past the ServerHello of a server lacking
        // RFC 5746; OpenSSL 3's refusal there would read as "DHE refused".
        let addr =
            crate::vulnerabilities::test_support::spawn_server_without_secure_renegotiation().await;
        let tester = LogjamTester::new(localhost_target(addr.port()));

        assert_eq!(
            tester
                .test_cipher_addr(addr, "DHE-RSA-AES128-SHA")
                .await
                .unwrap(),
            LogjamProbeStatus::Inconclusive
        );
    }

    #[tokio::test]
    async fn test_logjam_export_cipher_without_ssl3_is_inconclusive() {
        let addr = spawn_dummy_server(1).await;
        let tester = LogjamTester::new(localhost_target(addr.port()));

        assert_eq!(
            tester.test_cipher("EXP-RC4-MD5").await.unwrap(),
            LogjamProbeStatus::Inconclusive
        );
    }

    #[tokio::test]
    async fn export_cipher_is_inconclusive_when_ssl3_minimum_cannot_be_set() {
        let addr = spawn_dummy_server(1).await;
        let tester = LogjamTester::new(localhost_target(addr.port()));

        assert_eq!(
            tester
                .test_cipher_addr_with_ssl3_setter(addr, "EXP-RC4-MD5", |_| true)
                .await
                .unwrap(),
            LogjamProbeStatus::Inconclusive
        );
    }

    #[tokio::test]
    async fn test_logjam_measures_peer_dh_and_supported_dhe_cipher() {
        use std::sync::Arc;
        use std::time::Duration;

        let acceptor = Arc::new(local_dhe_acceptor());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (socket, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let acceptor = Arc::clone(&acceptor);
                tokio::task::spawn_blocking(move || {
                    let stream = socket.into_std().unwrap();
                    stream.set_nonblocking(false).unwrap();
                    acceptor.accept(stream).unwrap();
                })
                .await
                .unwrap();
            }
        });
        let tester = LogjamTester::new(localhost_target(addr.port()));

        assert_eq!(
            tester.test_weak_dh_params_addr(addr).await.unwrap(),
            (WeakDhStatus::Strong, None)
        );
        assert_eq!(
            tester.test_cipher("DHE-RSA-AES128-SHA").await.unwrap(),
            LogjamProbeStatus::Supported
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn weak_dh_probe_flags_a_common_1024_bit_prime() {
        let addr = crate::protocols::intolerance::spawn_tls12_server(
            "DHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0",
            Some(openssl::dh::Dh::get_1024_160().unwrap()),
            1,
        );
        let tester = LogjamTester::new(localhost_target(addr.port()));
        assert_eq!(
            tester.test_weak_dh_params_addr(addr).await.unwrap(),
            (
                WeakDhStatus::Weak {
                    bits: 1024,
                    common_prime: true
                },
                None
            )
        );
    }

    #[tokio::test]
    async fn weak_dh_probe_reports_ecdhe_only_server_as_strong() {
        use std::sync::Arc;
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let acceptor = Arc::new(local_tls12_acceptor("ECDHE-RSA-AES128-GCM-SHA256"));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
                .await
                .unwrap()
                .unwrap();
            tokio::task::spawn_blocking(move || {
                let stream = socket.into_std().unwrap();
                stream.set_nonblocking(false).unwrap();
                // No shared DHE suite: the server answers with handshake_failure.
                assert!(acceptor.accept(stream).is_err());
            })
            .await
            .unwrap();
            // The legacy DHE suite offer is refused the same way.
            let (mut socket, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let mut hello = vec![0u8; 16_384];
            assert!(socket.read(&mut hello).await.unwrap() > 0);
            socket
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
                .await
                .unwrap();
        });
        let tester = LogjamTester::new(localhost_target(addr.port()));

        assert_eq!(
            tester.test_weak_dh_params_addr(addr).await.unwrap(),
            (WeakDhStatus::Strong, None)
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn weak_dh_probe_measures_a_server_limited_to_legacy_dhe_suites() {
        use crate::vulnerabilities::test_support::offered_cipher_suites;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Like EDH-RSA-DES-CBC3-SHA with a 512-bit group: the OpenSSL DHE offer
        // is refused, the raw legacy-suite offer gets a DHE server flight.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut hello = vec![0u8; 16_384];
                let read = socket.read(&mut hello).await.unwrap();
                let response = if offered_cipher_suites(&hello[..read]).contains(&0x0016) {
                    legacy_dhe::tests::dhe_flight(&[0xff; 64])
                } else {
                    vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]
                };
                socket.write_all(&response).await.unwrap();
            }
        });
        let tester = LogjamTester::new(localhost_target(addr.port()));

        assert_eq!(
            tester.test_weak_dh_params_addr(addr).await.unwrap(),
            (
                WeakDhStatus::Weak {
                    bits: 512,
                    common_prime: false
                },
                Some("EDH-RSA-DES-CBC3-SHA".to_string())
            )
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn weak_dh_probe_is_inconclusive_when_the_legacy_dhe_probe_cannot_connect() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
        let logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer_logs = std::sync::Arc::clone(&logs);
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(move || LogBuffer(std::sync::Arc::clone(&writer_logs)))
            .finish();
        let _guard = crate::test_tracing::set_subscriber(subscriber);

        // The OpenSSL DHE offer is refused, then the server goes away: the
        // legacy DHE suites were never checked, so this is not a Strong verdict.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            // Close the listener before refusing, so the follow-up probe's
            // connection is refused deterministically.
            drop(listener);
            let mut hello = vec![0u8; 16_384];
            assert!(socket.read(&mut hello).await.unwrap() > 0);
            socket
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
                .await
                .unwrap();
        });
        let tester = LogjamTester::new(localhost_target(addr.port()));

        assert_eq!(
            tester.test_weak_dh_params_addr(addr).await.unwrap(),
            (WeakDhStatus::Inconclusive, None)
        );
        server.await.unwrap();
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        assert!(
            logs.contains("vulnerability.logjam.legacy_dhe_probe"),
            "{logs}"
        );
        assert!(logs.contains("\"level\":\"WARN\""), "{logs}");
        assert!(logs.contains("\"outcome\":\"failed\""), "{logs}");
    }

    #[test]
    fn locally_unavailable_suites_are_not_offerable() {
        assert!(locally_offerable("DHE-RSA-AES128-SHA"));
        assert!(!locally_offerable("NOT-A-REAL-CIPHER"));
    }

    #[tokio::test]
    async fn dhe_cipher_probes_are_conclusive_against_an_ecdhe_only_server() {
        use std::sync::Arc;

        let acceptor = Arc::new(local_tls12_acceptor("ECDHE-RSA-AES128-GCM-SHA256"));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                // Each DHE-only probe is refused with handshake_failure.
                let _ = acceptor.accept(stream);
            }
        });
        let tester = LogjamTester::new(localhost_target(addr.port()));

        let (supported, inconclusive) = tester.test_dhe_ciphers().await.unwrap();

        assert!(supported.is_empty());
        assert!(!inconclusive, "refused DHE suites must not be inconclusive");
    }

    #[cfg_attr(windows, ignore = "transport error classification differs on Windows")]
    #[tokio::test]
    async fn test_logjam_transport_anomaly_is_inconclusive() {
        let addr = spawn_dummy_server(1).await;
        let target = localhost_target(addr.port());

        let tester = LogjamTester::new(target);
        let result = tester.test_cipher("DHE-RSA-AES128-SHA").await.unwrap();

        assert_eq!(result, LogjamProbeStatus::Inconclusive);
    }

    #[tokio::test]
    async fn test_logjam_tls_rejection_is_not_supported() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut client_hello = [0u8; 4096];
            assert!(socket.read(&mut client_hello).await.unwrap() > 0);
            socket
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
                .await
                .unwrap();
        });
        let tester = LogjamTester::new(localhost_target(addr.port()));

        assert_eq!(
            tester.test_cipher("DHE-RSA-AES128-SHA").await.unwrap(),
            LogjamProbeStatus::NotSupported
        );
        server.await.unwrap();
    }

    /// A legacy DHE hello the server resets says nothing about its DH
    /// group: inconclusive, not the `Strong` of a refusal.
    #[tokio::test]
    async fn legacy_dhe_probe_reset_is_inconclusive() {
        let (addr, _resets) = crate::utils::test_support::spawn_reset_limiter(
            std::net::SocketAddr::from(([127, 0, 0, 1], 9)),
            0,
            std::time::Duration::from_secs(60),
        )
        .await;
        let tester = LogjamTester::new(localhost_target(addr.port()));
        assert_eq!(
            tester
                .legacy_dhe_status(addr, WeakDhStatus::Strong)
                .await
                .unwrap(),
            (WeakDhStatus::Inconclusive, None)
        );
    }

    /// An SSL 3.0-only DHE server (OpenSSL `s_server -ssl3`): it answers
    /// any hello offering 0x0033 (DHE-RSA-AES128-SHA) with an SSL 3.0
    /// ServerHello, ServerKeyExchange carrying `prime` and ServerHelloDone,
    /// and any other hello with a handshake_failure alert.
    async fn spawn_ssl3_dhe_server(prime: &'static [u8]) -> std::net::SocketAddr {
        use crate::vulnerabilities::test_support::{offered_cipher_suites, read_client_hello};
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let hello = read_client_hello(&mut socket).await;
                    let reply = if offered_cipher_suites(&hello).contains(&0x0033) {
                        legacy_dhe::tests::dhe_flight_for(0x0300, 0x0033, prime)
                    } else {
                        vec![0x15, 0x03, 0x00, 0x00, 0x02, 0x02, 0x28]
                    };
                    let _ = socket.write_all(&reply).await;
                });
            }
        });
        addr
    }

    /// The local OpenSSL refuses an SSL 3.0 ServerHello, so the weak-DH
    /// probe used to end inconclusive on SSL 3.0-only servers; the raw
    /// DHE offer reads the group from their ServerKeyExchange.
    #[tokio::test]
    async fn ssl3_only_server_dh_group_is_measured() {
        static INSECURE: [u8; 64] = [0xff; 64];
        static WEAK: [u8; 128] = [0xff; 128];
        static STRONG: [u8; 256] = [0xff; 256];
        let scan = |prime: &'static [u8]| async move {
            LogjamTester::new(localhost_target(spawn_ssl3_dhe_server(prime).await.port()))
                .test()
                .await
                .unwrap()
        };

        let insecure = scan(&INSECURE).await;
        assert!(
            insecure.vulnerable && !insecure.inconclusive,
            "{insecure:?}"
        );
        assert_eq!(insecure.weak_dh_bits, Some(512));
        assert_eq!(insecure.dhe_ciphers, ["DHE-RSA-AES128-SHA"]);

        // A 1024-bit group of its own is weak DH, not LOGJAM; the same size
        // as a common prime is.
        let weak = scan(&WEAK).await;
        assert!(!weak.vulnerable && !weak.inconclusive, "{weak:?}");
        assert!(weak.weak_dh_params && !weak.common_prime);
        assert_eq!(weak.weak_dh_bits, Some(1024));
        let oakley2: &'static [u8] = hex::decode(legacy_dhe::tests::OAKLEY_GROUP_2)
            .unwrap()
            .leak();
        let common = scan(oakley2).await;
        assert!(common.vulnerable && common.common_prime, "{common:?}");
        assert_eq!(common.severity(), crate::vulnerabilities::Severity::High);

        let strong = LogjamTester::new(localhost_target(
            spawn_ssl3_dhe_server(&STRONG).await.port(),
        ))
        .test()
        .await
        .unwrap();
        assert!(!strong.vulnerable && !strong.inconclusive, "{strong:?}");
        assert_eq!(
            strong.details,
            "Not vulnerable - DHE supported with strong parameters"
        );
        assert_eq!(strong.dhe_ciphers, ["DHE-RSA-AES128-SHA"]);
    }

    /// A DHE offer whose raw retry gets no readable answer keeps the
    /// verdict of the OpenSSL probe, and one refused with an alert is
    /// `Strong`.
    #[tokio::test]
    async fn unmeasured_raw_dhe_offer_keeps_the_openssl_verdict() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for reply in [&[][..], &[0x15, 0x03, 0x00, 0x00, 0x02, 0x02, 0x28][..]] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut hello = vec![0u8; 16_384];
                assert!(socket.read(&mut hello).await.unwrap() > 0);
                socket.write_all(reply).await.unwrap();
            }
        });
        let tester = LogjamTester::new(localhost_target(addr.port()));
        for expected in [WeakDhStatus::Inconclusive, WeakDhStatus::Strong] {
            assert_eq!(
                tester
                    .legacy_dhe_status(addr, WeakDhStatus::Inconclusive)
                    .await
                    .unwrap(),
                (expected, None)
            );
        }
    }

    #[test]
    fn unknown_raw_dhe_suites_are_named_by_wire_id() {
        assert_eq!(suite_name(0x0033).unwrap(), "DHE-RSA-AES128-SHA");
        assert_eq!(suite_name(0xfefe).unwrap(), "SSL_RSA_FIPS_WITH_DES_CBC_SHA");
        assert_eq!(suite_name(0xabab).unwrap(), "0xABAB");
    }
}
