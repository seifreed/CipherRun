// OpenSSL AES-NI Padding Oracle Vulnerability Test
// CVE-2016-2107
//
// OpenSSL 1.0.1d to 1.0.1s and 1.0.2 before 1.0.2h, on CPUs with AES-NI,
// decrypt AES-CBC-SHA1/SHA256 records in stitched assembly whose Lucky 13
// constant-time rewrite stopped checking that a record holds room for both
// the padding and the MAC (the rewrite shipped in 1.0.1d, so 1.0.1c and
// older are not affected). A MITM can use that as a padding oracle.
//
// Detection follows Filippo Valsorda's CVE-2016-2107 tester: complete a real
// AES-CBC handshake (the POODLE probes' raw handshake and record layer) and
// send one encrypted record of two blocks whose every byte is the padding
// length, so the padding is valid and covers the whole record. A vulnerable
// server's length computation underflows and it answers record_overflow; a
// patched or non-AES-NI one finds no MAC and answers bad_record_mac. Each
// AES-CBC family with stitched code (SHA-1 over TLS 1.0-1.2, SHA-256 over
// TLS 1.2) the server accepts is tested; record_overflow must repeat on a
// second connection before the server is reported vulnerable.

use crate::Result;
use crate::utils::network::Target;
use crate::vulnerabilities::poodle::crafted_cbc_record::{
    CbcFamily, CbcProtocol, CipherKind, Mac, RecordReaction, padding_only_reaction,
};
use std::time::Duration;

mod result;

pub use result::PaddingOracle2016Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CbcSupportStatus {
    Supported,
    NotSupported,
    Inconclusive,
}

fn classify_cbc_handshake_error(
    error: openssl::ssl::HandshakeError<std::net::TcpStream>,
) -> CbcSupportStatus {
    use openssl::ssl::{ErrorCode, HandshakeError};

    match error {
        HandshakeError::SetupFailure(_) | HandshakeError::WouldBlock(_) => {
            CbcSupportStatus::Inconclusive
        }
        HandshakeError::Failure(stream) => match stream.error().code() {
            ErrorCode::SYSCALL
            | ErrorCode::ZERO_RETURN
            | ErrorCode::WANT_READ
            | ErrorCode::WANT_WRITE => CbcSupportStatus::Inconclusive,
            _ => {
                let error = stream.error().to_string();
                classify_cbc_handshake_error_string(&error)
            }
        },
    }
}

fn classify_cbc_handshake_error_string(error: &str) -> CbcSupportStatus {
    let lower = error.to_ascii_lowercase();
    if lower.contains("dh key too small") || lower.contains("modulus too small") {
        // The hello offered only AES-CBC suites and the server chose one: its
        // ServerKeyExchange carried a DH group below OpenSSL's floor
        // (dh480.badssl.com), which this client refuses after the ServerHello.
        CbcSupportStatus::Supported
    } else if !crate::utils::network::is_transport_anomaly_error(error) && lower.contains("alert") {
        // The server refused the AES-CBC-only hello with a TLS alert.
        CbcSupportStatus::NotSupported
    } else {
        // A transport anomaly or a local OpenSSL failure says nothing about
        // the server's suites.
        CbcSupportStatus::Inconclusive
    }
}

fn probe_with_cbc_protocol_bounds(
    bounds_supported: bool,
    probe: impl FnOnce() -> Result<CbcSupportStatus>,
) -> Result<CbcSupportStatus> {
    if bounds_supported {
        probe()
    } else {
        Ok(CbcSupportStatus::Inconclusive)
    }
}

fn configure_and_probe_cbc<T>(
    configure: impl FnOnce() -> std::result::Result<T, openssl::error::ErrorStack>,
    probe: impl FnOnce(T) -> Result<CbcSupportStatus>,
) -> Result<CbcSupportStatus> {
    probe(configure()?)
}

fn map_cbc_probe_task<T>(result: std::result::Result<T, tokio::task::JoinError>) -> Result<T> {
    result.map_err(|error| crate::TlsError::Other(format!("Spawn blocking failed: {error}")))
}

/// TLS alert descriptions (RFC 5246 §7.2). OpenSSL 1.0.x without the
/// stitched code answers the record with decryption_failed (the SSL 3.0 /
/// TLS 1.0 name of the same rejection) on some suites.
const BAD_RECORD_MAC: u8 = 20;
const DECRYPTION_FAILED: u8 = 21;
const RECORD_OVERFLOW: u8 = 22;

/// AES-CBC families with stitched AES-NI decryption in OpenSSL 1.0.1/1.0.2
/// (`aesni_cbc_hmac_sha1`, and `aesni_cbc_hmac_sha256` in 1.0.2), newest
/// protocol first.
const STITCHED_FAMILIES: [CbcFamily; 4] = [
    CbcFamily {
        protocol: CbcProtocol::Tls12,
        cipher: CipherKind::Aes,
        mac: Mac::Sha1,
    },
    CbcFamily {
        protocol: CbcProtocol::Tls12,
        cipher: CipherKind::Aes,
        mac: Mac::Sha256,
    },
    CbcFamily {
        protocol: CbcProtocol::Tls11,
        cipher: CipherKind::Aes,
        mac: Mac::Sha1,
    },
    CbcFamily {
        protocol: CbcProtocol::Tls10,
        cipher: CipherKind::Aes,
        mac: Mac::Sha1,
    },
];

/// How a server answered the padding-only record over one family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum FamilyVerdict {
    /// record_overflow on two connections.
    Vulnerable,
    /// bad_record_mac or decryption_failed (this alert description).
    NotVulnerable(u8),
    /// Anything else; the reason says what.
    Inconclusive(String),
}

/// Per-family verdicts of the record probe (families the server refused
/// are absent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RecordProbeOutcome {
    pub(super) families: Vec<(CbcFamily, FamilyVerdict)>,
}

/// How a reaction reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    RecordOverflow,
    /// bad_record_mac or decryption_failed.
    Rejected(u8),
    Other,
}

fn answer(reaction: &RecordReaction) -> Answer {
    match reaction.alert_description {
        Some(RECORD_OVERFLOW) => Answer::RecordOverflow,
        Some(description @ (BAD_RECORD_MAC | DECRYPTION_FAILED)) => Answer::Rejected(description),
        _ => Answer::Other,
    }
}

/// The name of a rejection alert.
pub(super) fn rejection_name(description: u8) -> &'static str {
    match description {
        DECRYPTION_FAILED => "decryption_failed",
        _ => "bad_record_mac",
    }
}

fn describe_reaction(reaction: &RecordReaction) -> String {
    match (reaction.alerted, reaction.alert_description) {
        (true, Some(description)) => format!("answered alert {description}"),
        (true, None) => "sent an alert that could not be decrypted".to_string(),
        (false, _) if reaction.app_data => "answered with application data".to_string(),
        (false, _) if reaction.closed => "closed the connection without an alert".to_string(),
        (false, _) => "kept the connection open without answering".to_string(),
    }
}

/// The verdict of a family from its first reaction; `None` when it was
/// record_overflow, which a second connection must confirm.
fn first_verdict(first: &RecordReaction) -> Option<FamilyVerdict> {
    match answer(first) {
        Answer::RecordOverflow => None,
        Answer::Rejected(description) => Some(FamilyVerdict::NotVulnerable(description)),
        Answer::Other => Some(FamilyVerdict::Inconclusive(format!(
            "the server {} instead of bad_record_mac, decryption_failed or record_overflow",
            describe_reaction(first)
        ))),
    }
}

fn log_record_probe_failed(family: CbcFamily, error: &crate::TlsError) {
    #[rustfmt::skip]
    tracing::debug!(event_name = "vulnerability.padding_oracle_2016.probe_failed", family = %family, error_code = error.observability_code(), "CVE-2016-2107 record probe failed");
}

/// OpenSSL Padding Oracle 2016 vulnerability tester (CVE-2016-2107)
pub struct PaddingOracle2016Tester<'a> {
    target: &'a Target,
    connect_timeout: Duration,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_server_mode: bool,
    starttls_hostname: Option<String>,
    /// SNI override (`--sni-name`); `None` derives it from the target hostname.
    sni_hostname: Option<String>,
    /// Versions the protocol scan found refused: a family of one of them
    /// whose probe connection failed is a family the server refuses.
    refused_protocols: Vec<crate::protocols::Protocol>,
}

impl<'a> PaddingOracle2016Tester<'a> {
    /// Create new Padding Oracle 2016 tester
    pub fn new(target: &'a Target) -> Self {
        Self {
            target,
            connect_timeout: Duration::from_secs(10),
            starttls: None,
            starttls_server_mode: false,
            starttls_hostname: None,
            sni_hostname: None,
            refused_protocols: Vec::new(),
        }
    }

    /// Configure STARTTLS negotiation before the padding-oracle probe.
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

    /// The versions the protocol scan found conclusively refused.
    pub fn with_refused_protocols(mut self, refused: Vec<crate::protocols::Protocol>) -> Self {
        self.refused_protocols = refused;
        self
    }

    /// Send `sni` (from `--sni-name`) instead of the target hostname as SNI.
    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni_hostname = sni;
        self
    }

    fn probe_addr(&self) -> Result<std::net::SocketAddr> {
        crate::utils::target_addrs::first_socket_addr(self.target)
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
            self.target,
            self.starttls_hostname.as_deref(),
            self.starttls_server_mode,
        )
        .await
    }

    /// Test for CVE-2016-2107 Padding Oracle vulnerability
    ///
    /// This vulnerability only affects:
    /// - OpenSSL 1.0.1 - 1.0.1t
    /// - OpenSSL 1.0.2 - 1.0.2h
    /// - When AES-NI (hardware acceleration) is enabled
    /// - With CBC mode ciphers (not GCM)
    pub async fn test(&self) -> Result<PaddingOracle2016Result> {
        // CVE-2016-2107 is in the TLS 1.0-1.2 AES-CBC record code (OpenSSL
        // uses no stitched cipher for SSL 3.0): a server the protocol scan
        // found refusing all three (SSL 3.0-only, TLS 1.3-only) has nothing
        // to probe, and its SSL 3.0 answers to the probe settle nothing.
        let tls_versions = [
            crate::protocols::Protocol::TLS10,
            crate::protocols::Protocol::TLS11,
            crate::protocols::Protocol::TLS12,
        ];
        if tls_versions
            .iter()
            .all(|protocol| self.refused_protocols.contains(protocol))
        {
            return Ok(PaddingOracle2016Result::from_cbc_status(
                CbcSupportStatus::NotSupported,
            ));
        }

        // Step 1: Check if server supports AES-CBC ciphers
        let cbc_status = self.check_aes_cbc_support().await?;

        if cbc_status != CbcSupportStatus::Supported {
            return Ok(PaddingOracle2016Result::from_cbc_status(cbc_status));
        }

        // Step 2: send the padding-only record over every stitched family
        Ok(PaddingOracle2016Result::from_record_probe(
            self.probe_records().await,
        ))
    }

    /// One padding-only record per stitched family the server accepts, and
    /// a second one where the first answer was record_overflow.
    async fn probe_records(&self) -> RecordProbeOutcome {
        let mut families = Vec::new();
        for family in STITCHED_FAMILIES {
            let first = match self.record_reaction(family).await {
                Ok(Some(reaction)) => reaction,
                Ok(None) => continue,
                Err(_) if self.refused_protocols.contains(&family.protocol.protocol()) => {
                    #[rustfmt::skip]
                    tracing::debug!(event_name = "vulnerability.padding_oracle_2016.refused_protocol", protocol = %family.protocol.protocol(), outcome = "refused", "Failed record probe in a protocol the server refuses counts as a refused family");
                    continue;
                }
                Err(error) => {
                    families.push((family, FamilyVerdict::Inconclusive(error)));
                    continue;
                }
            };
            let verdict = match first_verdict(&first) {
                Some(verdict) => verdict,
                None => self.confirm_overflow(family).await,
            };
            families.push((family, verdict));
        }
        RecordProbeOutcome { families }
    }

    /// Send the record again after a record_overflow answer.
    async fn confirm_overflow(&self, family: CbcFamily) -> FamilyVerdict {
        match self.record_reaction(family).await {
            Ok(Some(reaction)) if answer(&reaction) == Answer::RecordOverflow => {
                FamilyVerdict::Vulnerable
            }
            Ok(Some(reaction)) => FamilyVerdict::Inconclusive(format!(
                "record_overflow did not repeat: on a second connection the server {}",
                describe_reaction(&reaction)
            )),
            Ok(None) => FamilyVerdict::Inconclusive(
                "the server refused the confirming connection".to_string(),
            ),
            Err(reason) => FamilyVerdict::Inconclusive(reason),
        }
    }

    /// The reaction over `family`; `Err` holds why the probe failed.
    async fn record_reaction(
        &self,
        family: CbcFamily,
    ) -> std::result::Result<Option<RecordReaction>, String> {
        padding_only_reaction(
            self.target,
            family,
            self.starttls,
            self.starttls_hostname.as_deref(),
            self.starttls_server_mode,
            self.sni_hostname.as_deref(),
        )
        .await
        .map_err(|error| {
            log_record_probe_failed(family, &error);
            format!("the probe connection failed: {error}")
        })
    }

    /// Check if server supports AES-CBC cipher suites
    async fn check_aes_cbc_support(&self) -> Result<CbcSupportStatus> {
        self.check_aes_cbc_support_addr(self.probe_addr()?).await
    }

    async fn check_aes_cbc_support_addr(
        &self,
        addr: std::net::SocketAddr,
    ) -> Result<CbcSupportStatus> {
        use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};

        // Every AES-CBC suite, whatever its key exchange (CVE-2016-2107 is in
        // the AES-CBC record code, not the handshake); GCM and CCM are AEAD.
        // Security level 0 keeps TLS 1.0/1.1 and 1024-bit DH servers in reach.
        let aes_cbc_ciphers = "AES:!AESGCM:!AESCCM:!PSK:!SRP:@SECLEVEL=0";

        let stream = match self.starttls_connect(addr, self.connect_timeout).await {
            Ok(s) => s,
            Err(_) => return Ok(CbcSupportStatus::Inconclusive),
        };

        let std_stream =
            crate::utils::network::into_blocking_std_stream(stream, self.connect_timeout)?;

        let (hostname, use_sni) = crate::utils::network::openssl_hostname_and_sni(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );
        let result = crate::utils::task::spawn_blocking_with_current_span(
            move || -> Result<CbcSupportStatus> {
                let mut builder = SslConnector::builder(SslMethod::tls())?;
                // Certificate validity is irrelevant to CBC cipher support; a verifying
                // connector would surface a "certificate verify failed" handshake error
                // that the classifier treats as NotSupported, false-negativing bad-cert
                // hosts.
                builder.set_verify(SslVerifyMode::NONE);
                crate::utils::legacy_openssl::accept_servers_without_secure_renegotiation(
                    &mut builder,
                );

                // Set cipher list to only CBC mode
                builder.set_security_level(0);
                builder.set_cipher_list(aes_cbc_ciphers)?;

                // Try TLS 1.0, 1.1, 1.2 (CVE affects these versions)
                let bounds_supported = builder
                    .set_min_proto_version(Some(SslVersion::TLS1))
                    .is_ok()
                    && builder
                        .set_max_proto_version(Some(SslVersion::TLS1_2))
                        .is_ok();

                probe_with_cbc_protocol_bounds(bounds_supported, || {
                    let connector = builder.build();

                    configure_and_probe_cbc(
                        || connector.configure(),
                        |configuration| {
                            match configuration
                                .use_server_name_indication(use_sni)
                                .connect(&hostname, std_stream)
                            {
                                Ok(_ssl_stream) => {
                                    // Successfully connected with AES-CBC cipher
                                    Ok(CbcSupportStatus::Supported)
                                }
                                Err(error) => Ok(classify_cbc_handshake_error(error)),
                            }
                        },
                    )
                })
            },
        )
        .await;
        map_cbc_probe_task(result)?
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::vulnerabilities::test_support::spawn_dummy_server;
    use std::net::IpAddr;

    /// A family whose probe connection failed is inconclusive, unless the
    /// protocol scan found its protocol refused (a server that resets every
    /// TLS 1.0 hello).
    #[tokio::test]
    async fn failed_record_probes_in_refused_protocols_count_as_refused_families() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let target = Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .unwrap();

        let outcome = PaddingOracle2016Tester::new(&target).probe_records().await;
        assert_eq!(outcome.families.len(), STITCHED_FAMILIES.len());
        assert!(
            outcome
                .families
                .iter()
                .all(|(_, verdict)| matches!(verdict, FamilyVerdict::Inconclusive(_)))
        );

        let outcome = PaddingOracle2016Tester::new(&target)
            .with_refused_protocols(vec![crate::protocols::Protocol::TLS10])
            .probe_records()
            .await;
        let protocols: Vec<CbcProtocol> = outcome
            .families
            .iter()
            .map(|(family, _)| family.protocol)
            .collect();
        assert_eq!(
            protocols,
            [CbcProtocol::Tls12, CbcProtocol::Tls12, CbcProtocol::Tls11]
        );
    }

    #[test]
    fn test_cbc_protocol_bounds_treat_each_openssl_failure_as_inconclusive() {
        use std::cell::Cell;

        // One probe closure type for both calls keeps them on one instantiation.
        fn recording_probe(called: &Cell<bool>) -> impl FnOnce() -> Result<CbcSupportStatus> + '_ {
            move || {
                called.set(true);
                Ok(CbcSupportStatus::Supported)
            }
        }

        let probe_called = Cell::new(false);
        assert_eq!(
            probe_with_cbc_protocol_bounds(false, recording_probe(&probe_called))
                .expect("unsupported protocol bounds should be inconclusive"),
            CbcSupportStatus::Inconclusive
        );
        assert!(!probe_called.get(), "unsupported bounds must skip probing");

        assert_eq!(
            probe_with_cbc_protocol_bounds(true, recording_probe(&probe_called))
                .expect("supported protocol bounds should run the probe"),
            CbcSupportStatus::Supported
        );
    }

    #[tokio::test]
    async fn test_cbc_probe_task_cancellation_maps_to_an_error() {
        let task = tokio::spawn(async { std::future::pending::<()>().await });
        task.abort();

        let error = map_cbc_probe_task(task.await)
            .expect_err("cancelled blocking work should become a diagnostic error");

        assert!(
            matches!(error, crate::TlsError::Other(message) if message.contains("Spawn blocking failed"))
        );
    }

    #[tokio::test]
    async fn test_without_socket_addresses_returns_an_error() {
        let target = Target {
            hostname: "example.com".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        };

        assert!(matches!(
            PaddingOracle2016Tester::new(&target).test().await,
            Err(crate::TlsError::NoSocketAddresses)
        ));
    }

    #[test]
    fn test_padding_oracle_handshake_error_classification() {
        assert_eq!(
            classify_cbc_handshake_error_string("connection reset by peer"),
            CbcSupportStatus::Inconclusive
        );
        assert_eq!(
            classify_cbc_handshake_error_string(
                "error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:ssl/record/rec_layer_s3.c:916:SSL alert number 40"
            ),
            CbcSupportStatus::NotSupported
        );
        // OpenSSL refusing a sub-512-bit DH group the server sent with the
        // AES-CBC suite it chose: the server supports AES-CBC.
        assert_eq!(
            classify_cbc_handshake_error_string(
                "error:0280007E:Diffie-Hellman routines:DH_check_params_ex:modulus too small:crypto/dh/dh_check.c:41:"
            ),
            CbcSupportStatus::Supported
        );
        assert_eq!(
            classify_cbc_handshake_error_string("error:0A000179:SSL routines::dh key too small"),
            CbcSupportStatus::Supported
        );
        // A local failure without a server alert proves nothing.
        assert_eq!(
            classify_cbc_handshake_error_string(
                "error:0A00010B:SSL routines:ssl3_get_record:wrong version number"
            ),
            CbcSupportStatus::Inconclusive
        );
        assert_eq!(
            classify_cbc_handshake_error(openssl::ssl::HandshakeError::SetupFailure(
                openssl::error::ErrorStack::get(),
            )),
            CbcSupportStatus::Inconclusive
        );
    }

    #[test]
    fn connector_configuration_failure_skips_the_cbc_probe() {
        let mut probe_called = false;
        let result = configure_and_probe_cbc::<()>(
            || Err(openssl::error::ErrorStack::get()),
            |()| {
                probe_called = true;
                Ok(CbcSupportStatus::Supported)
            },
        );

        assert!(result.is_err());
        assert!(!probe_called);
    }

    #[tokio::test]
    async fn blocking_probe_join_failures_keep_their_operation_context() {
        let task = tokio::spawn(async {});
        task.abort();
        let join_error = task
            .await
            .expect_err("aborted task should return a join error");

        let error = map_cbc_probe_task::<()>(Err(join_error))
            .expect_err("join errors should map to the probe operation");

        assert!(error.to_string().contains("Spawn blocking failed"));
    }

    fn local_tls_acceptor(cipher_list: &str) -> openssl::ssl::SslAcceptor {
        use openssl::asn1::Asn1Time;
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;
        use openssl::ssl::{SslAcceptor, SslMethod, SslVersion};
        use openssl::x509::{X509Builder, X509NameBuilder};

        let key = PKey::from_rsa(Rsa::generate(2048).expect("test key should generate"))
            .expect("test key should build");
        let mut name = X509NameBuilder::new().expect("test certificate name should build");
        name.append_entry_by_text("CN", "example.com")
            .expect("test common name should be set");
        let name = name.build();
        let mut certificate = X509Builder::new().expect("test certificate should build");
        certificate.set_version(2).expect("version should be set");
        let serial = openssl::bn::BigNum::from_u32(1)
            .expect("serial should build")
            .to_asn1_integer()
            .expect("serial should convert");
        certificate
            .set_serial_number(&serial)
            .expect("serial should be set");
        certificate
            .set_subject_name(&name)
            .expect("subject should be set");
        certificate
            .set_issuer_name(&name)
            .expect("issuer should be set");
        certificate
            .set_pubkey(&key)
            .expect("public key should be set");
        certificate
            .set_not_before(&Asn1Time::days_from_now(0).expect("start time should build"))
            .expect("start time should be set");
        certificate
            .set_not_after(&Asn1Time::days_from_now(1).expect("end time should build"))
            .expect("end time should be set");
        certificate
            .sign(&key, MessageDigest::sha256())
            .expect("test certificate should be signed");

        let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls())
            .expect("test TLS acceptor should build");
        acceptor
            .set_private_key(&key)
            .expect("test server key should be set");
        acceptor
            .set_certificate(&certificate.build())
            .expect("test certificate should be set");
        acceptor
            .set_cipher_list(cipher_list)
            .expect("test server cipher list should be valid");
        acceptor
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .expect("TLS 1.2 minimum should be set");
        acceptor
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .expect("TLS 1.2 maximum should be set");
        acceptor.build()
    }

    /// What the scripted server does on one connection.
    #[derive(Clone, Copy)]
    enum Conn {
        /// Complete the handshake (if the client's suites allow it), read
        /// the client's next raw record and answer it with `Reply`.
        Serve(Reply),
        /// Read the ClientHello and close before answering it.
        Drop,
    }

    #[derive(Clone, Copy)]
    enum Reply {
        /// Hand the record to OpenSSL, which answers bad_record_mac.
        OpenSsl,
        /// Answer with this plaintext alert, as the vulnerable AES-NI
        /// OpenSSL answers record_overflow.
        Alert(u8),
        /// Close without an alert.
        Close,
    }

    /// Serves `script` connection by connection, then `Serve(OpenSsl)` for
    /// up to `extra` more; the listener closes after that.
    fn spawn_scripted_server(
        acceptor: openssl::ssl::SslAcceptor,
        script: Vec<Conn>,
        extra: usize,
    ) -> Target {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let tail = std::iter::repeat_n(Conn::Serve(Reply::OpenSsl), extra);
            for conn in script.into_iter().chain(tail) {
                let (mut socket, _) = listener.accept().unwrap();
                let Conn::Serve(reply) = conn else {
                    // Read the ClientHello first, so the close is a FIN.
                    let mut header = [0u8; 5];
                    socket.read_exact(&mut header).unwrap();
                    let mut hello =
                        vec![0u8; usize::from(u16::from_be_bytes([header[3], header[4]]))];
                    socket.read_exact(&mut hello).unwrap();
                    continue;
                };
                let Ok(mut tls) = acceptor.accept(socket) else {
                    continue;
                };
                match reply {
                    Reply::OpenSsl => {
                        let mut buf = [0u8; 64];
                        while tls.ssl_read(&mut buf).is_ok() {}
                    }
                    Reply::Alert(description) => {
                        let mut header = [0u8; 5];
                        if tls.get_mut().read_exact(&mut header).is_err() {
                            continue;
                        }
                        let mut fragment =
                            vec![0u8; usize::from(u16::from_be_bytes([header[3], header[4]]))];
                        tls.get_mut().read_exact(&mut fragment).unwrap();
                        let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, description];
                        tls.get_mut().write_all(&alert).unwrap();
                    }
                    Reply::Close => {
                        let mut header = [0u8; 5];
                        drop(tls.get_mut().read_exact(&mut header));
                    }
                }
            }
        });
        Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()]).unwrap()
    }

    /// TLS 1.2 server with AES128-SHA only: the support check, then one
    /// record connection (two after record_overflow); the other families
    /// are refused in the handshake.
    fn tls12_aes_sha_server(script: Vec<Conn>, extra: usize) -> Target {
        spawn_scripted_server(local_tls_acceptor("AES128-SHA:@SECLEVEL=0"), script, extra)
    }

    /// Regression: the check never sent a record and always reported the
    /// "session keys are unavailable" limitation. A server answering the
    /// padding-only record with record_overflow twice, as an AES-NI
    /// OpenSSL 1.0.2g does, is vulnerable.
    #[tokio::test]
    async fn record_overflow_twice_is_vulnerable() {
        let target = tls12_aes_sha_server(
            vec![
                Conn::Serve(Reply::OpenSsl),
                Conn::Serve(Reply::Alert(RECORD_OVERFLOW)),
                Conn::Serve(Reply::Alert(RECORD_OVERFLOW)),
            ],
            3,
        );
        let result = PaddingOracle2016Tester::new(&target).test().await.unwrap();

        assert!(result.vulnerable, "{}", result.details);
        assert!(!result.inconclusive);
        assert!(
            result
                .details
                .contains("TLS 1.2 AES-CBC/SHA-1 record_overflow")
        );
    }

    /// A patched server (OpenSSL 3) answers bad_record_mac: not vulnerable.
    #[tokio::test]
    async fn patched_openssl_server_is_not_vulnerable() {
        let target = tls12_aes_sha_server(Vec::new(), 5);
        let result = PaddingOracle2016Tester::new(&target).test().await.unwrap();

        assert!(!result.vulnerable);
        assert!(!result.inconclusive, "{}", result.details);
        assert!(
            result
                .details
                .contains("TLS 1.2 AES-CBC/SHA-1 bad_record_mac")
        );
    }

    #[tokio::test]
    async fn unconfirmed_record_overflow_is_inconclusive() {
        for (confirm, reason) in [
            (
                Conn::Serve(Reply::Alert(BAD_RECORD_MAC)),
                "record_overflow did not repeat: on a second connection the server answered alert 20",
            ),
            (Conn::Drop, "the server refused the confirming connection"),
        ] {
            let target = tls12_aes_sha_server(
                vec![
                    Conn::Serve(Reply::OpenSsl),
                    Conn::Serve(Reply::Alert(RECORD_OVERFLOW)),
                    confirm,
                ],
                3,
            );
            let result = PaddingOracle2016Tester::new(&target).test().await.unwrap();

            assert!(!result.vulnerable);
            assert!(result.inconclusive);
            assert!(result.details.contains(reason), "{}", result.details);
        }
    }

    /// A failed probe connection (the server went away) is inconclusive,
    /// as is a close without an alert.
    #[tokio::test]
    async fn failed_or_silent_record_probes_are_inconclusive() {
        let target = tls12_aes_sha_server(
            vec![
                Conn::Serve(Reply::OpenSsl),
                Conn::Serve(Reply::Alert(RECORD_OVERFLOW)),
            ],
            0,
        );
        let result = PaddingOracle2016Tester::new(&target).test().await.unwrap();
        assert!(result.inconclusive);
        assert!(
            result.details.contains("the probe connection failed"),
            "{}",
            result.details
        );

        let target = tls12_aes_sha_server(
            vec![Conn::Serve(Reply::OpenSsl), Conn::Serve(Reply::Close)],
            3,
        );
        let result = PaddingOracle2016Tester::new(&target).test().await.unwrap();
        assert!(result.inconclusive);
        assert!(
            result
                .details
                .contains("closed the connection without an alert"),
            "{}",
            result.details
        );
    }

    /// AES-CBC with a SHA-384 MAC only: no stitched AES-NI code to test.
    #[tokio::test]
    async fn aes_sha384_only_server_has_no_testable_family() {
        let acceptor = crate::vulnerabilities::test_support::legacy_cipher_acceptor(
            openssl::ssl::SslVersion::TLS1_2,
            "ECDHE-ECDSA-AES256-SHA384",
        );
        let target = spawn_scripted_server(acceptor, Vec::new(), 5);
        let result = PaddingOracle2016Tester::new(&target).test().await.unwrap();

        assert!(result.cbc_supported && result.inconclusive);
        assert!(
            result.details.contains("stitched AES-NI"),
            "{}",
            result.details
        );
    }

    #[test]
    fn reactions_other_than_the_two_alerts_are_described() {
        let reaction = |alerted, alert_description, app_data, closed| RecordReaction {
            alerted,
            alert_description,
            app_data,
            closed,
        };
        for (reaction, text) in [
            (reaction(true, Some(10), false, true), "answered alert 10"),
            (
                reaction(true, None, false, true),
                "sent an alert that could not be decrypted",
            ),
            (
                reaction(false, None, true, false),
                "answered with application data",
            ),
            (
                reaction(false, None, false, true),
                "closed the connection without an alert",
            ),
            (
                reaction(false, None, false, false),
                "kept the connection open without answering",
            ),
        ] {
            let Some(FamilyVerdict::Inconclusive(reason)) = first_verdict(&reaction) else {
                panic!("{reaction:?}");
            };
            assert!(reason.contains(text), "{reason}");
        }
    }

    /// Regression: the probe offered only static-RSA AES-CBC suites at
    /// OpenSSL's default security level, so a TLS 1.0 server or one with
    /// (EC)DHE AES-CBC suites only was reported as not supporting AES-CBC.
    #[tokio::test]
    async fn legacy_ecdhe_cbc_server_is_detected_as_supporting_cbc() {
        let acceptor = crate::vulnerabilities::test_support::legacy_cipher_acceptor(
            openssl::ssl::SslVersion::TLS1,
            "ECDHE-ECDSA-AES128-SHA",
        );
        let target = spawn_scripted_server(acceptor, Vec::new(), 5);

        let result = PaddingOracle2016Tester::new(&target).test().await.unwrap();

        assert!(result.cbc_supported, "{}", result.details);
        assert!(!result.inconclusive, "{}", result.details);
        assert!(
            result
                .details
                .contains("TLS 1.0 AES-CBC/SHA-1 bad_record_mac")
        );
    }

    #[tokio::test]
    async fn test_only_aead_server_is_classified_as_not_supporting_cbc() {
        use std::time::Duration;

        let acceptor = local_tls_acceptor("ECDHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let address = listener
            .local_addr()
            .expect("listener address should exist");
        let server = tokio::spawn(async move {
            let (socket, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
                .await
                .expect("CBC probe should connect")
                .expect("listener should accept the probe");
            let stream = socket.into_std().expect("socket should become blocking");
            stream
                .set_nonblocking(false)
                .expect("server socket should become blocking");
            assert!(acceptor.accept(stream).is_err());
        });
        let target = Target::with_ips(
            "example.com".to_string(),
            address.port(),
            vec![address.ip()],
        )
        .expect("loopback target should be valid");

        let result = PaddingOracle2016Tester::new(&target)
            .test()
            .await
            .expect("AEAD-only server should return a clean classification");
        server.await.expect("test TLS server should finish");

        assert!(!result.vulnerable);
        assert!(!result.inconclusive);
        assert!(!result.cbc_supported);
        assert!(result.details.contains("no AES-CBC suite over TLS 1.0-1.2"));
    }

    /// An SSL 3.0-only server answers the TLS AES-CBC probe with an SSL 3.0
    /// ServerHello, which settled nothing, so the TLS-only CVE-2016-2107 was
    /// inconclusive although the protocol scan found TLS 1.0-1.2 refused.
    #[tokio::test]
    async fn ssl3_only_server_has_no_tls_aes_cbc_to_probe() {
        use crate::protocols::Protocol;
        let addr = crate::vulnerabilities::test_support::spawn_ssl3_only_server(&[0x002f]).await;
        let target = crate::vulnerabilities::test_support::localhost_target(addr.port());

        let result = PaddingOracle2016Tester::new(&target)
            .with_refused_protocols(vec![Protocol::TLS12, Protocol::TLS11, Protocol::TLS10])
            .test()
            .await
            .unwrap();

        assert!(!result.vulnerable, "{}", result.details);
        assert!(!result.inconclusive, "{}", result.details);
        assert!(
            result.details.contains("no AES-CBC suite over TLS 1.0-1.2"),
            "{}",
            result.details
        );
    }

    #[tokio::test]
    async fn server_without_secure_renegotiation_is_not_reported_as_lacking_cbc() {
        // OpenSSL 3 aborts the handshake with a server lacking RFC 5746 unless
        // told otherwise; that local refusal is no evidence about AES-CBC.
        let addr =
            crate::vulnerabilities::test_support::spawn_server_without_secure_renegotiation().await;
        let target = crate::vulnerabilities::test_support::localhost_target(addr.port());

        let result = PaddingOracle2016Tester::new(&target).test().await.unwrap();

        assert!(result.inconclusive, "{}", result.details);
        assert!(!result.details.contains("no AES-CBC suite"));
    }

    #[tokio::test]
    async fn test_padding_oracle_inactive_target_is_inconclusive() {
        let addr = spawn_dummy_server(1).await;
        let target = Target::with_ips(
            "example.com".to_string(),
            addr.port(),
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .expect("test assertion should succeed");

        let tester = PaddingOracle2016Tester::new(&target);
        let result = tester.test().await.expect("test assertion should succeed");

        assert!(!result.vulnerable);
        assert!(result.inconclusive);
        assert!(result.details.to_ascii_lowercase().contains("inconclusive"));
    }

    #[tokio::test]
    #[ignore] // Requires network access
    async fn test_padding_oracle_modern_server() {
        let target = Target::parse("www.google.com:443")
            .await
            .expect("test assertion should succeed");
        let tester = PaddingOracle2016Tester::new(&target);

        let result = tester.test().await.expect("test assertion should succeed");

        assert!(!result.vulnerable);
    }
}
