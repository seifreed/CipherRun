// Key Exchange Groups Enumeration (Curves, DH groups, PQ groups)

use crate::Result;
use crate::utils::network::Target;
use openssl::ssl::{SslConnector, SslConnectorBuilder, SslMethod, SslRef, SslVerifyMode};
use serde::{Deserialize, Serialize};
use tokio::time::Duration;

mod raw_tls12;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupType {
    EllipticCurve,
    FiniteField,
    PostQuantum,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyExchangeGroup {
    pub name: String,
    pub iana_value: u16,
    pub group_type: GroupType,
    pub bits: u16,
    pub supported: bool,
    /// True for classical groups (ECDH, DHE, finite-field) — broken by Shor's algorithm
    pub quantum_vulnerable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupEnumerationResult {
    pub groups: Vec<KeyExchangeGroup>,
    pub measured: bool,
    pub details: String,
}

/// Static description of a key exchange group and the OpenSSL groups-list name
/// used to offer it during a probe.
struct GroupSpec {
    name: &'static str,
    openssl_name: &'static str,
    iana_value: u16,
    group_type: GroupType,
    bits: u16,
    quantum_vulnerable: bool,
}

/// IANA code point of the pre-standard X25519Kyber768Draft00 hybrid.
const KYBER_DRAFT: u16 = 0x6399;

/// Support for `group` from a raw ClientHello that offered only that group:
/// the server choosing it means supported; choosing anything else or
/// refusing the handshake means not supported; no answer is inconclusive.
fn raw_group_outcome(
    hello: &crate::protocols::pq_client_hello::HelloProbeResult,
    group: u16,
) -> GroupProbeOutcome {
    use crate::protocols::pq_client_hello::HelloProbeOutcome as Outcome;
    let chosen = group_name(group).map(str::to_string);
    match hello.outcome {
        Outcome::ServerHello | Outcome::HelloRetryRequest if hello.selected_group == chosen => {
            GroupProbeOutcome::Supported
        }
        Outcome::ServerHello | Outcome::HelloRetryRequest | Outcome::Alert => {
            GroupProbeOutcome::NotSupported
        }
        _ => GroupProbeOutcome::Inconclusive,
    }
}

/// IANA code point of the X25519MLKEM768 hybrid group (draft-ietf-tls-ecdhe-mlkem).
pub(crate) const X25519_MLKEM768: u16 = 0x11EC;

const MLKEM_Q: u16 = 3329;

/// Display name of a probed group's IANA code point, if CipherRun knows it.
pub(crate) fn group_name(iana_value: u16) -> Option<&'static str> {
    GROUP_SPECS
        .iter()
        .find(|spec| spec.iana_value == iana_value)
        .map(|spec| spec.name)
}

/// A well-formed ML-KEM encapsulation key of rank `k` (FIPS 203 Table 2:
/// 2 for ML-KEM-512, 3 for ML-KEM-768, 4 for ML-KEM-1024), 384*k+32 bytes:
/// every coefficient is reduced modulo q, so it passes the FIPS 203 §7.2
/// input check a server runs before encapsulating. The matching
/// decapsulation key is never needed because the probes stop at the
/// ServerHello.
pub(crate) fn mlkem_encapsulation_key(k: usize) -> Vec<u8> {
    use rand::{Rng, RngExt};
    let mut rng = rand::rng();
    let mut key = Vec::with_capacity(384 * k + 32);
    // ByteEncode12 packs two coefficients into three bytes.
    for _ in 0..(k * 256 / 2) {
        let a = rng.random_range(0..MLKEM_Q);
        let b = rng.random_range(0..MLKEM_Q);
        key.push(a as u8);
        key.push(((a >> 8) | ((b & 0x0f) << 4)) as u8);
        key.push((b >> 4) as u8);
    }
    let mut rho = [0u8; 32];
    rng.fill_bytes(&mut rho);
    key.extend_from_slice(&rho);
    key
}

/// Key exchange groups probed during enumeration, in offer order.
const GROUP_SPECS: &[GroupSpec] = &[
    // Elliptic curves — quantum-vulnerable (Shor's algorithm).
    GroupSpec {
        name: "secp256r1 (P-256)",
        openssl_name: "P-256",
        iana_value: 23,
        group_type: GroupType::EllipticCurve,
        bits: 256,
        quantum_vulnerable: true,
    },
    GroupSpec {
        name: "secp384r1 (P-384)",
        openssl_name: "P-384",
        iana_value: 24,
        group_type: GroupType::EllipticCurve,
        bits: 384,
        quantum_vulnerable: true,
    },
    GroupSpec {
        name: "secp521r1 (P-521)",
        openssl_name: "P-521",
        iana_value: 25,
        group_type: GroupType::EllipticCurve,
        bits: 521,
        quantum_vulnerable: true,
    },
    GroupSpec {
        name: "x25519",
        openssl_name: "X25519",
        iana_value: 29,
        group_type: GroupType::EllipticCurve,
        bits: 253,
        quantum_vulnerable: true,
    },
    GroupSpec {
        name: "x448",
        openssl_name: "X448",
        iana_value: 30,
        group_type: GroupType::EllipticCurve,
        bits: 448,
        quantum_vulnerable: true,
    },
    // Finite field (DHE, RFC 7919) — quantum-vulnerable (Shor's algorithm).
    GroupSpec {
        name: "ffdhe2048",
        openssl_name: "ffdhe2048",
        iana_value: 256,
        group_type: GroupType::FiniteField,
        bits: 2048,
        quantum_vulnerable: true,
    },
    GroupSpec {
        name: "ffdhe3072",
        openssl_name: "ffdhe3072",
        iana_value: 257,
        group_type: GroupType::FiniteField,
        bits: 3072,
        quantum_vulnerable: true,
    },
    GroupSpec {
        name: "ffdhe4096",
        openssl_name: "ffdhe4096",
        iana_value: 258,
        group_type: GroupType::FiniteField,
        bits: 4096,
        quantum_vulnerable: true,
    },
    GroupSpec {
        name: "ffdhe6144",
        openssl_name: "ffdhe6144",
        iana_value: 259,
        group_type: GroupType::FiniteField,
        bits: 6144,
        quantum_vulnerable: true,
    },
    GroupSpec {
        name: "ffdhe8192",
        openssl_name: "ffdhe8192",
        iana_value: 260,
        group_type: GroupType::FiniteField,
        bits: 8192,
        quantum_vulnerable: true,
    },
    // Post-quantum hybrid groups — quantum-safe.
    GroupSpec {
        name: "X25519Kyber768Draft00",
        openssl_name: "X25519Kyber768Draft00",
        iana_value: KYBER_DRAFT,
        group_type: GroupType::PostQuantum,
        bits: 768,
        quantum_vulnerable: false,
    },
    GroupSpec {
        name: "X25519MLKEM768",
        openssl_name: "X25519MLKEM768",
        iana_value: X25519_MLKEM768,
        group_type: GroupType::PostQuantum,
        bits: 768,
        quantum_vulnerable: false,
    },
    GroupSpec {
        name: "SecP256r1MLKEM768",
        openssl_name: "SecP256r1MLKEM768",
        iana_value: 0x11EB,
        group_type: GroupType::PostQuantum,
        bits: 768,
        quantum_vulnerable: false,
    },
    GroupSpec {
        name: "SecP384r1MLKEM1024",
        openssl_name: "SecP384r1MLKEM1024",
        iana_value: 0x11ED,
        group_type: GroupType::PostQuantum,
        bits: 1024,
        quantum_vulnerable: false,
    },
    // Pure ML-KEM groups (draft-ietf-tls-mlkem), offered e.g. by google.com.
    GroupSpec {
        name: "MLKEM512",
        openssl_name: "MLKEM512",
        iana_value: 0x0200,
        group_type: GroupType::PostQuantum,
        bits: 512,
        quantum_vulnerable: false,
    },
    GroupSpec {
        name: "MLKEM768",
        openssl_name: "MLKEM768",
        iana_value: 0x0201,
        group_type: GroupType::PostQuantum,
        bits: 768,
        quantum_vulnerable: false,
    },
    GroupSpec {
        name: "MLKEM1024",
        openssl_name: "MLKEM1024",
        iana_value: 0x0202,
        group_type: GroupType::PostQuantum,
        bits: 1024,
        quantum_vulnerable: false,
    },
];

const PROBE_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const PROBE_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);

/// TLS 1.2-and-below suites offered with an elliptic-curve or post-quantum
/// group: every ECDHE suite (CBC, 3DES, RC4 and NULL included) at security
/// level 0, so TLS 1.0/1.1-only and CBC-only servers are measured too. ECDHE
/// only, so a completed handshake used one of the offered curves (OpenSSL
/// rejects any other); offering DHE as well let servers lacking the group
/// fall back to their own DH parameters. TLS 1.3 ciphersuites are not
/// governed by this list and always use a named group.
const GROUP_ECDHE_CIPHER_LIST: &str = "ECDHE:@SECLEVEL=0";

/// TLS 1.2-and-below suites offered with an ffdhe group: every DHE suite, at
/// security level 0. The server picks the DH prime, so the handshake proves
/// the group only when the prime is the offered RFC 7919 one (see
/// `completed_handshake_outcome`).
const GROUP_FFDHE_CIPHER_LIST: &str = "DHE:@SECLEVEL=0";

/// The TLS 1.2 cipher list that can only complete with `group`.
fn group_kx_cipher_list(group: &str) -> &'static str {
    if group.starts_with("ffdhe") {
        GROUP_FFDHE_CIPHER_LIST
    } else {
        GROUP_ECDHE_CIPHER_LIST
    }
}

/// Support for the offered `group` once a probe handshake completed. TLS 1.3
/// key shares and TLS 1.2 ECDHE curves are checked by OpenSSL against what
/// was offered; a TLS 1.2 DHE prime is the server's own choice, so an ffdhe
/// group counts only when the server sent that RFC 7919 prime.
fn completed_handshake_outcome(ssl: &SslRef, group: &str) -> GroupProbeOutcome {
    use crate::protocols::signatures::server_flight::{Tls12KeyExchangeGroup, finite_field_group};
    if !group.starts_with("ffdhe") || ssl.version2() == Some(openssl::ssl::SslVersion::TLS1_3) {
        return GroupProbeOutcome::Supported;
    }
    let prime = ssl
        .peer_tmp_key()
        .and_then(|key| key.dh())
        .map(|dh| dh.prime_p().to_vec());
    let sent_bits = match prime.as_deref().map(finite_field_group) {
        Ok(Some(Tls12KeyExchangeGroup::FiniteField {
            bits,
            rfc7919: true,
        })) => Some(bits),
        _ => None,
    };
    if sent_bits.is_some_and(|bits| group == format!("ffdhe{bits}")) {
        return GroupProbeOutcome::Supported;
    }
    #[rustfmt::skip]
    tracing::debug!(event_name = "tls.group.probe.dhe_prime_mismatch", group, sent_ffdhe_bits = sent_bits, outcome = "not_supported", "TLS 1.2 DHE handshake used the server's own prime, not the offered ffdhe group");
    GroupProbeOutcome::NotSupported
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GroupProbeOutcome {
    /// Server completed a handshake using only this group.
    Supported,
    /// Server rejected a handshake offering only this group.
    NotSupported,
    /// Network/transport error — support could not be determined.
    Inconclusive,
    /// The local OpenSSL build cannot offer this group, so the server's support
    /// cannot be tested (treated as not-supported but excluded from "measured").
    Unprobeable,
}

#[cfg_attr(coverage_nightly, inline(never))]
fn group_probe_task_outcome(
    result: std::result::Result<
        std::result::Result<GroupProbeOutcome, GroupProbeOutcome>,
        tokio::task::JoinError,
    >,
    group: &str,
) -> GroupProbeOutcome {
    match result {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(outcome)) => outcome,
        Err(error) => {
            let error_code = if error.is_panic() {
                "panic"
            } else {
                "cancelled"
            };
            #[rustfmt::skip]
            tracing::warn!(event_name = "tls.group.probe_task.failed", group, error_type = "join_error", error_code, outcome = "inconclusive", "TLS key exchange group probe task failed");
            GroupProbeOutcome::Inconclusive
        }
    }
}

/// Classify an OpenSSL handshake error string as a transient transport problem
/// (inconclusive) versus a genuine protocol-level rejection (not supported).
fn is_operational_tls_error(error: &str) -> bool {
    let error = error.to_ascii_lowercase();
    error.contains("unexpected eof")
        || error.contains("connection reset")
        || error.contains("reset by peer")
        || error.contains("connection refused")
        || error.contains("timed out")
        || error.contains("timeout")
        || error.contains("closed")
        || error.contains("shutdown while in init")
        || error.contains("errno=54")
        // A write into a reset connection (EPIPE, "Broken pipe (os error
        // 32)") and an aborted one ("Software caused connection abort"):
        // resets, not refusals.
        || error.contains("broken pipe")
        || error.contains("connection abort")
}

fn configure_group_builder(
    builder: &mut SslConnectorBuilder,
    group: &str,
    cipher_list: &str,
) -> std::result::Result<(), GroupProbeOutcome> {
    builder
        .set_groups_list(group)
        .map_err(|_| GroupProbeOutcome::Unprobeable)?;
    builder
        .set_cipher_list(cipher_list)
        .map_err(|_| GroupProbeOutcome::Inconclusive)?;
    Ok(())
}

/// `configure_group_builder` with the cipher list matching the group type.
fn configure_group_kx(
    builder: &mut SslConnectorBuilder,
    group: &str,
) -> std::result::Result<(), GroupProbeOutcome> {
    configure_group_builder(builder, group, group_kx_cipher_list(group))
}

/// TLS 1.3 only, offering the single signature scheme `sigalg` (OpenSSL
/// name, e.g. `mldsa65`). The client rejects a CertificateVerify made with
/// any other scheme, so a completed handshake proves the server signs with
/// it; a scheme the local OpenSSL cannot offer is unprobeable.
fn configure_tls13_sigalg(
    builder: &mut SslConnectorBuilder,
    sigalg: &str,
) -> std::result::Result<(), GroupProbeOutcome> {
    use openssl::ssl::SslVersion;
    inconclusive_on_ssl_setup_failure(builder.set_min_proto_version(Some(SslVersion::TLS1_3)))?;
    inconclusive_on_ssl_setup_failure(builder.set_max_proto_version(Some(SslVersion::TLS1_3)))?;
    builder
        .set_sigalgs_list(sigalg)
        .map_err(|_| GroupProbeOutcome::Unprobeable)
}

/// Configures a probe connector for one offered parameter.
type ProbeConfigurator =
    fn(&mut SslConnectorBuilder, &str) -> std::result::Result<(), GroupProbeOutcome>;

fn inconclusive_on_ssl_setup_failure<T>(
    result: std::result::Result<T, openssl::error::ErrorStack>,
) -> std::result::Result<T, GroupProbeOutcome> {
    result.map_err(|_| GroupProbeOutcome::Inconclusive)
}

fn group_connector_builder() -> std::result::Result<SslConnectorBuilder, GroupProbeOutcome> {
    inconclusive_on_ssl_setup_failure(SslConnector::builder(SslMethod::tls()))
}

pub struct GroupTester {
    target: Target,
    sni_hostname: Option<String>,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_hostname: Option<String>,
    starttls_server_mode: bool,
}

impl GroupTester {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            sni_hostname: None,
            starttls: None,
            starttls_hostname: None,
            starttls_server_mode: false,
        }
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

    /// SNI override (`--sni-name`) sent in every group probe.
    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni_hostname = sni;
        self
    }

    /// A post-quantum group the linked OpenSSL cannot offer (the pre-standard
    /// X25519Kyber768Draft00 on OpenSSL 3.5+, and every ML-KEM group on a
    /// system OpenSSL older than 3.5) is probed with a raw ClientHello
    /// offering only that group with a valid key share. These groups exist in
    /// TLS 1.3 only, so a TLS 1.2 answer means the group is not supported.
    // ponytail: first address only, like the other raw PQ probes.
    async fn probe_raw_group(&self, group: u16) -> GroupProbeOutcome {
        let share = match crate::protocols::handshake::key_share_public_key(group) {
            Ok(share) => share,
            Err(error) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "groups.raw_probe.no_key_share", group, error = %error, "No key share generator for a group the local TLS library cannot offer");
                return GroupProbeOutcome::Unprobeable;
            }
        };
        let tester =
            crate::protocols::pq_client_hello::PqClientHelloTester::new(self.target.clone())
                .with_sni(self.sni_hostname.clone())
                .with_starttls(self.starttls, self.starttls_hostname.clone())
                .with_starttls_server_mode(self.starttls_server_mode);
        let probe = tester
            .probe_group_preference(&[group], &[(group, share)])
            .await;
        raw_group_outcome(&probe.hello, group)
    }

    pub async fn enumerate_groups(&self) -> Result<GroupEnumerationResult> {
        self.enumerate_specs(GROUP_SPECS).await
    }

    async fn enumerate_specs(&self, specs: &[GroupSpec]) -> Result<GroupEnumerationResult> {
        let mut groups = Vec::with_capacity(specs.len());
        let mut saw_supported = false;
        let mut saw_not_supported = false;
        let mut saw_inconclusive = false;
        let mut unprobeable = Vec::new();

        let mut outcomes = Vec::with_capacity(specs.len());
        for spec in specs {
            let mut outcome = self.probe_group(spec.openssl_name).await;
            if outcome == GroupProbeOutcome::Unprobeable
                && spec.group_type == GroupType::PostQuantum
            {
                outcome = self.probe_raw_group(spec.iana_value).await;
            }
            outcomes.push(outcome);
        }
        let discovered = self.discover_curves_raw(specs, &outcomes).await;
        saw_inconclusive |= discovered.1;

        for (spec, outcome) in specs.iter().zip(outcomes) {
            let outcome = raw_tls12::merge_raw_outcome(outcome, spec.iana_value, &discovered.0);
            match outcome {
                GroupProbeOutcome::Supported => saw_supported = true,
                GroupProbeOutcome::NotSupported => saw_not_supported = true,
                GroupProbeOutcome::Inconclusive => saw_inconclusive = true,
                GroupProbeOutcome::Unprobeable => unprobeable.push(spec.name),
            }
            groups.push(KeyExchangeGroup {
                name: spec.name.to_string(),
                iana_value: spec.iana_value,
                group_type: spec.group_type,
                bits: spec.bits,
                supported: outcome == GroupProbeOutcome::Supported,
                quantum_vulnerable: spec.quantum_vulnerable,
            });
        }

        let measured = saw_supported || saw_not_supported;
        let supported: Vec<&str> = groups
            .iter()
            .filter(|g| g.supported)
            .map(|g| g.name.as_str())
            .collect();
        let details = build_details(measured, &supported, &unprobeable, saw_inconclusive);

        Ok(GroupEnumerationResult {
            groups,
            measured,
            details,
        })
    }

    /// Discover with raw TLS 1.2 ClientHellos the elliptic curves no OpenSSL
    /// handshake proved: every curve when none completed (the server's ECDHE
    /// suites are ones the linked OpenSSL cannot offer, such as RC4, or it
    /// needs several curves offered together), otherwise the refused ones,
    /// offered beside the proven curves. A TLS 1.2 server with an ECDSA
    /// certificate (OpenSSL) refuses a single-curve offer that omits the
    /// certificate's curve, so x25519, P-384 or P-521 alone look unsupported
    /// although the server negotiates them for any real client. Returns the
    /// discovered curves and whether a raw probe was inconclusive; once
    /// OpenSSL proved curves, an inconclusive raw probe leaves its refusals
    /// standing and the enumeration conclusive.
    async fn discover_curves_raw(
        &self,
        specs: &[GroupSpec],
        outcomes: &[GroupProbeOutcome],
    ) -> (Vec<u16>, bool) {
        let curves = specs
            .iter()
            .zip(outcomes)
            .filter(|(spec, _)| spec.group_type == GroupType::EllipticCurve);
        let proven: Vec<u16> = curves
            .clone()
            .filter(|(_, outcome)| **outcome == GroupProbeOutcome::Supported)
            .map(|(spec, _)| spec.iana_value)
            .collect();
        let candidates: Vec<u16> = curves
            .filter(|(_, outcome)| {
                proven.is_empty() || **outcome == GroupProbeOutcome::NotSupported
            })
            .map(|(spec, _)| spec.iana_value)
            .collect();
        if candidates.is_empty() {
            return (Vec::new(), false);
        }
        let (discovered, inconclusive) = self.discover_tls12_curves(&candidates, &proven).await;
        #[rustfmt::skip]
        tracing::debug!(event_name = "groups.raw_discovery.completed", discovered = discovered.len(), proven = proven.len(), inconclusive, "Raw TLS 1.2 curve discovery completed");
        (discovered, inconclusive && proven.is_empty())
    }

    /// Probe whether the server supports a single key exchange group by offering
    /// only that group (and group-using ciphers) in a handshake.
    pub(crate) async fn probe_group(&self, openssl_name: &str) -> GroupProbeOutcome {
        self.probe_group_with_stream_converter(
            openssl_name,
            configure_group_kx,
            crate::utils::network::into_blocking_std_stream,
        )
        .await
    }

    /// Whether the server completes a TLS 1.3 handshake when offered only the
    /// signature scheme `sigalg` (OpenSSL name), on the same addresses,
    /// STARTTLS and SNI settings as the group probes.
    pub(crate) async fn probe_tls13_signature_scheme(&self, sigalg: &str) -> GroupProbeOutcome {
        self.probe_group_with_stream_converter(
            sigalg,
            configure_tls13_sigalg,
            crate::utils::network::into_blocking_std_stream,
        )
        .await
    }

    /// `configure` and `convert_stream` are plain function pointers so every
    /// probe kind and test converter shares one compiled copy of this loop.
    async fn probe_group_with_stream_converter(
        &self,
        openssl_name: &str,
        configure: ProbeConfigurator,
        convert_stream: fn(tokio::net::TcpStream, Duration) -> Result<std::net::TcpStream>,
    ) -> GroupProbeOutcome {
        let Ok(addr) = crate::utils::target_addrs::first_socket_addr(&self.target) else {
            return GroupProbeOutcome::Inconclusive;
        };

        let hostname = self
            .starttls_hostname
            .clone()
            .unwrap_or_else(|| self.target.hostname.clone());

        let connected = if let Some(starttls) = self.starttls {
            crate::utils::network::connect_with_starttls(
                addr,
                PROBE_CONNECT_TIMEOUT,
                Some(starttls),
                &hostname,
                self.starttls_server_mode,
            )
            .await
        } else {
            crate::utils::network::connect_with_timeout(addr, PROBE_CONNECT_TIMEOUT, None).await
        };
        let std_stream = match connected
            .and_then(|stream| convert_stream(stream, PROBE_HANDSHAKE_TIMEOUT))
        {
            Ok(stream) => stream,
            Err(error) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "groups.probe.connect_failed", error_code = error.observability_code(), "Key-exchange group probe could not connect");
                return GroupProbeOutcome::Inconclusive;
            }
        };

        let (hostname, use_sni) = crate::utils::network::openssl_hostname_and_sni(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );
        let group_name = openssl_name.to_string();
        let openssl_name = group_name.clone();
        let task_result = crate::utils::task::spawn_blocking_with_current_span(
            move || -> std::result::Result<GroupProbeOutcome, GroupProbeOutcome> {
                let mut builder = group_connector_builder()?;
                builder.set_verify(SslVerifyMode::NONE);

                // If the local OpenSSL cannot offer this group (e.g. a post-quantum group
                // on an older build), the server's support cannot be determined — report
                // it as unprobeable rather than falsely claiming it is unsupported.
                configure(&mut builder, &openssl_name)?;

                let connector = builder.build();
                let configured = inconclusive_on_ssl_setup_failure(connector.configure())?;
                let outcome = match configured
                    .use_server_name_indication(use_sni)
                    .connect(&hostname, std_stream)
                {
                    Ok(stream) => completed_handshake_outcome(stream.ssl(), &openssl_name),
                    Err(error) => {
                        if is_operational_tls_error(&error.to_string()) {
                            GroupProbeOutcome::Inconclusive
                        } else {
                            GroupProbeOutcome::NotSupported
                        }
                    }
                };
                Ok(outcome)
            },
        )
        .await;
        group_probe_task_outcome(task_result, &group_name)
    }
}

/// Build the human-readable summary for a group enumeration result.
fn build_details(
    measured: bool,
    supported: &[&str],
    unprobeable: &[&str],
    saw_inconclusive: bool,
) -> String {
    if !measured {
        return "Key exchange group support could not be measured — no group probe \
                completed a conclusive handshake (target unreachable or every probe errored)."
            .to_string();
    }

    let mut details = if supported.is_empty() {
        "No configured key exchange group was negotiated.".to_string()
    } else {
        format!("Supported key exchange groups: {}.", supported.join(", "))
    };

    if !unprobeable.is_empty() {
        details.push_str(&format!(
            " Not testable with the local TLS library: {}.",
            unprobeable.join(", ")
        ));
    }
    if saw_inconclusive {
        details.push_str(" Some group probes were inconclusive (transport errors or server answers outside the offer), so the list may be incomplete.");
    }

    details
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Write,
        sync::{Arc, Mutex},
    };

    #[derive(Clone)]
    struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

    struct CapturedLogsWriter(Arc<Mutex<Vec<u8>>>);

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedLogs {
        type Writer = CapturedLogsWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CapturedLogsWriter(self.0.clone())
        }
    }

    impl Write for CapturedLogsWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .map_err(|_| std::io::Error::other("test log buffer lock poisoned"))?
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn cancelled_group_probe_task_is_logged_and_inconclusive() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(CapturedLogs(output.clone()))
            .finish();
        let task = tokio::spawn(async { Ok::<_, GroupProbeOutcome>(GroupProbeOutcome::Supported) });
        task.abort();
        let cancelled = task.await;
        let panicked = tokio::spawn(async {
            let outcome = Ok::<_, GroupProbeOutcome>(GroupProbeOutcome::Supported);
            if outcome.is_ok() {
                panic!("controlled group probe task panic");
            }
            outcome
        })
        .await;

        let (successful_outcome, setup_error_outcome, cancelled_outcome, panicked_outcome) =
            crate::test_tracing::with_subscriber(subscriber, || {
                (
                    group_probe_task_outcome(Ok(Ok(GroupProbeOutcome::Supported)), "P-521"),
                    group_probe_task_outcome(Ok(Err(GroupProbeOutcome::Inconclusive)), "P-384"),
                    group_probe_task_outcome(cancelled, "P-256"),
                    group_probe_task_outcome(panicked, "P-384"),
                )
            });

        assert_eq!(successful_outcome, GroupProbeOutcome::Supported);
        assert_eq!(setup_error_outcome, GroupProbeOutcome::Inconclusive);
        assert_eq!(cancelled_outcome, GroupProbeOutcome::Inconclusive);
        assert_eq!(panicked_outcome, GroupProbeOutcome::Inconclusive);
        let logs = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert_eq!(logs.matches("tls.group.probe_task.failed").count(), 2);
        assert!(logs.contains("\"error_code\":\"cancelled\""));
        assert!(logs.contains("\"error_code\":\"panic\""));
    }

    #[tokio::test]
    async fn group_probe_without_addresses_is_inconclusive() {
        let tester = GroupTester::new(Target {
            hostname: "example.com".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        });

        assert_eq!(
            tester.probe_group("P-256").await,
            GroupProbeOutcome::Inconclusive
        );
    }

    #[tokio::test]
    async fn group_probe_skips_addresses_that_refuse_tcp_connections() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let address = listener
            .local_addr()
            .expect("listener address should exist");
        drop(listener);

        let target = Target::with_ips(
            "example.com".to_string(),
            address.port(),
            vec![address.ip()],
        )
        .expect("loopback target should be valid");

        assert_eq!(
            GroupTester::new(target).probe_group("P-256").await,
            GroupProbeOutcome::Inconclusive
        );
    }

    #[tokio::test]
    async fn group_probe_skips_addresses_when_blocking_stream_conversion_fails() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let address = listener
            .local_addr()
            .expect("listener address should exist");
        let server = tokio::spawn(async move {
            listener
                .accept()
                .await
                .expect("group probe should connect before conversion");
        });
        let target = Target::with_ips(
            "example.com".to_string(),
            address.port(),
            vec![address.ip()],
        )
        .expect("loopback target should be valid");

        let outcome = GroupTester::new(target)
            .probe_group_with_stream_converter("P-256", configure_group_kx, |_, _| {
                Err(crate::TlsError::Other(
                    "test conversion failure".to_string(),
                ))
            })
            .await;
        server.await.expect("loopback server should finish");

        assert_eq!(outcome, GroupProbeOutcome::Inconclusive);
    }

    #[tokio::test]
    async fn group_probe_skips_the_probe_when_starttls_negotiation_fails() {
        let address = crate::vulnerabilities::test_support::spawn_dummy_server(1).await;
        let target = Target::with_ips(
            "example.com".to_string(),
            address.port(),
            vec![address.ip()],
        )
        .expect("loopback target should be valid");

        let outcome = GroupTester::new(target)
            .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP), None)
            .probe_group("P-256")
            .await;

        assert_eq!(outcome, GroupProbeOutcome::Inconclusive);
    }

    #[tokio::test]
    async fn group_probe_attempts_tls_after_starttls_negotiation_succeeds() {
        use std::time::Duration;
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let address = listener
            .local_addr()
            .expect("listener address should exist");
        let server = tokio::spawn(async move {
            let (socket, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
                .await
                .expect("STARTTLS probe should connect")
                .expect("listener should accept the probe");
            let mut socket = BufReader::new(socket);
            socket
                .get_mut()
                .write_all(b"220 ready\r\n")
                .await
                .expect("server should send its SMTP greeting");
            let mut command = String::new();
            socket
                .read_line(&mut command)
                .await
                .expect("server should receive EHLO");
            socket
                .get_mut()
                .write_all(b"250-localhost\r\n250-STARTTLS\r\n250 OK\r\n")
                .await
                .expect("server should advertise STARTTLS");
            command.clear();
            socket
                .read_line(&mut command)
                .await
                .expect("server should receive STARTTLS");
            socket
                .get_mut()
                .write_all(b"220 begin TLS\r\n")
                .await
                .expect("server should accept STARTTLS");
            let mut client_hello = [0; 1];
            let _ = socket.read_exact(&mut client_hello).await;
        });
        let target = Target::with_ips(
            "example.com".to_string(),
            address.port(),
            vec![address.ip()],
        )
        .expect("loopback target should be valid");

        let outcome = GroupTester::new(target)
            .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP), None)
            .probe_group("P-256")
            .await;
        server.await.expect("SMTP test server should finish");

        assert_eq!(outcome, GroupProbeOutcome::Inconclusive);
    }

    #[tokio::test]
    async fn group_probe_reports_a_rejected_group_as_not_supported() {
        use std::time::Duration;
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let port = listener
            .local_addr()
            .expect("listener address should exist")
            .port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
                .await
                .expect("the resolved address should be tried")
                .expect("listener should accept the probe");
            stream
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
                .await
                .expect("server should send a TLS rejection");
        });
        let target = Target::with_ips(
            "example.com".to_string(),
            port,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .expect("loopback target should be valid");

        let outcome = GroupTester::new(target).probe_group("P-256").await;
        server.await.expect("loopback test server should finish");

        assert_eq!(outcome, GroupProbeOutcome::NotSupported);
    }

    #[tokio::test]
    async fn group_probe_sends_the_sni_override_not_the_xmpp_hostname() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let port = listener
            .local_addr()
            .expect("listener address should exist")
            .port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("probe should connect");
            let mut client_hello = vec![0u8; 4096];
            let read = stream
                .read(&mut client_hello)
                .await
                .expect("ClientHello should be read");
            stream
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
                .await
                .expect("server should send a TLS rejection");
            client_hello.truncate(read);
            client_hello
        });
        let target = Target::with_ips(
            "example.com".to_string(),
            port,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .expect("loopback target should be valid");

        let outcome = GroupTester::new(target)
            .with_sni(Some("vhost.example.net".to_string()))
            .with_starttls(None, Some("xmpp.example.org".to_string()))
            .probe_group("P-256")
            .await;
        let client_hello = server.await.expect("loopback test server should finish");

        assert_eq!(outcome, GroupProbeOutcome::NotSupported);
        let contains = |needle: &[u8]| client_hello.windows(needle.len()).any(|w| w == needle);
        assert!(contains(b"vhost.example.net"));
        assert!(!contains(b"xmpp.example.org"));
    }

    #[tokio::test]
    async fn enumeration_lists_groups_the_local_library_cannot_offer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let address = listener
            .local_addr()
            .expect("listener address should exist");
        let target = Target::with_ips(
            "example.com".to_string(),
            address.port(),
            vec![address.ip()],
        )
        .expect("loopback target should be valid");
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.expect("probe should connect");
        });
        let spec = GroupSpec {
            name: "NotAGroup",
            openssl_name: "not-a-valid-openssl-group",
            iana_value: 0xfefe,
            group_type: GroupType::EllipticCurve,
            bits: 0,
            quantum_vulnerable: true,
        };
        let result = GroupTester::new(target)
            .enumerate_specs(std::slice::from_ref(&spec))
            .await
            .expect("enumeration should return its outcomes");
        server.await.expect("loopback server should finish");
        assert!(!result.measured);
        assert!(!result.groups[0].supported);
    }

    /// TLS 1.3 ServerHello record whose key_share selects `group`.
    fn tls13_server_hello_selecting(group: u16) -> Vec<u8> {
        let mut key_share = group.to_be_bytes().to_vec();
        key_share.extend_from_slice(&[0x00, 0x04, 1, 2, 3, 4]);
        let mut extensions = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33];
        extensions.extend_from_slice(&(key_share.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&key_share);
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x11; 32]);
        body.extend_from_slice(&[0x00, 0x13, 0x01, 0x00]);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        let mut handshake = vec![0x02, 0x00];
        handshake.extend_from_slice(&(body.len() as u16).to_be_bytes());
        handshake.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x03];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    /// A system OpenSSL older than 3.5 cannot offer ML-KEM groups; they are
    /// then probed with a raw ClientHello instead of being left unmeasured.
    #[tokio::test]
    async fn post_quantum_groups_the_local_library_cannot_offer_are_raw_probed() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let address = listener
            .local_addr()
            .expect("listener address should exist");
        let target = Target::with_ips(
            "example.com".to_string(),
            address.port(),
            vec![address.ip()],
        )
        .expect("loopback target should be valid");
        let server = tokio::spawn(async move {
            // The OpenSSL probe connects before it finds it cannot offer the group.
            let (_openssl, _) = listener.accept().await.expect("probe should connect");
            let (mut stream, _) = listener.accept().await.expect("raw probe should connect");
            let mut hello = vec![0u8; 8192];
            let read = stream
                .read(&mut hello)
                .await
                .expect("ClientHello should arrive");
            assert!(read > 0);
            stream
                .write_all(&tls13_server_hello_selecting(X25519_MLKEM768))
                .await
                .expect("ServerHello should be written");
        });
        let spec = GroupSpec {
            name: "X25519MLKEM768",
            openssl_name: "not-a-valid-openssl-group",
            iana_value: X25519_MLKEM768,
            group_type: GroupType::PostQuantum,
            bits: 768,
            quantum_vulnerable: false,
        };
        let result = GroupTester::new(target)
            .enumerate_specs(std::slice::from_ref(&spec))
            .await
            .expect("enumeration should return its outcomes");
        server.await.expect("loopback server should finish");
        assert!(result.measured);
        assert!(result.groups[0].supported);
    }

    #[tokio::test]
    async fn raw_probe_without_a_key_share_generator_stays_unprobeable() {
        let target = Target::with_ips(
            "example.com".to_string(),
            9,
            vec!["127.0.0.1".parse().expect("valid IP")],
        )
        .expect("loopback target should be valid");
        assert_eq!(
            GroupTester::new(target).probe_raw_group(0xfefe).await,
            GroupProbeOutcome::Unprobeable
        );
    }

    #[tokio::test]
    async fn group_probe_reports_locally_unavailable_groups() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let address = listener
            .local_addr()
            .expect("listener address should exist");
        let target = Target::with_ips(
            "example.com".to_string(),
            address.port(),
            vec![address.ip()],
        )
        .expect("loopback target should be valid");
        let (release, wait) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.expect("probe should connect");
            let _ = wait.await;
        });

        let outcome = GroupTester::new(target)
            .probe_group("not-a-valid-openssl-group")
            .await;
        let _ = release.send(());
        server.await.expect("loopback server should finish");

        assert_eq!(outcome, GroupProbeOutcome::Unprobeable);
    }

    #[test]
    fn tls13_sigalg_configuration_rejects_unknown_schemes() {
        let mut builder = SslConnector::builder(SslMethod::tls()).expect("builder");
        assert_eq!(
            configure_tls13_sigalg(&mut builder, "not-a-sigalg"),
            Err(GroupProbeOutcome::Unprobeable)
        );
        let mut builder = SslConnector::builder(SslMethod::tls()).expect("builder");
        assert_eq!(configure_tls13_sigalg(&mut builder, "mldsa65"), Ok(()));
    }

    #[test]
    fn invalid_group_cipher_configuration_is_inconclusive() {
        let mut builder = SslConnector::builder(SslMethod::tls())
            .expect("OpenSSL should create a TLS connector builder");

        let outcome = configure_group_builder(&mut builder, "P-256", "not-a-cipher-suite")
            .expect_err("an unsupported cipher list should fail configuration");

        assert_eq!(outcome, GroupProbeOutcome::Inconclusive);
    }

    #[test]
    fn openssl_setup_errors_are_inconclusive() {
        let outcome =
            inconclusive_on_ssl_setup_failure::<()>(Err(openssl::error::ErrorStack::get()));

        assert_eq!(outcome, Err(GroupProbeOutcome::Inconclusive));
    }

    #[tokio::test]
    async fn group_enumeration_records_protocol_rejections_as_measured() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let address = listener
            .local_addr()
            .expect("listener address should exist");
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let _ = stream
                    .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
                    .await;
            }
        });
        let target = Target::with_ips(
            "example.com".to_string(),
            address.port(),
            vec![address.ip()],
        )
        .expect("loopback target should be valid");

        let result = GroupTester::new(target)
            .enumerate_groups()
            .await
            .expect("group enumeration should return its probe outcomes");
        server.abort();

        assert!(result.measured);
        assert!(result.details.contains("No configured key exchange group"));
    }

    #[tokio::test]
    async fn group_enumeration_records_a_successful_handshake() {
        use openssl::asn1::Asn1Time;
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;
        use openssl::ssl::{SslAcceptor, SslMethod};
        use openssl::x509::{X509Builder, X509NameBuilder};
        use std::time::Duration;

        let key = PKey::from_rsa(Rsa::generate(2048).expect("test RSA key should generate"))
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
        certificate.set_pubkey(&key).expect("key should be set");
        certificate
            .set_not_before(&Asn1Time::days_from_now(0).expect("start time should build"))
            .expect("start time should be set");
        certificate
            .set_not_after(&Asn1Time::days_from_now(1).expect("end time should build"))
            .expect("end time should be set");
        certificate
            .sign(&key, MessageDigest::sha256())
            .expect("test certificate should be signed");

        let mut acceptor =
            SslAcceptor::mozilla_intermediate(SslMethod::tls()).expect("acceptor should build");
        acceptor
            .set_private_key(&key)
            .expect("server key should be set");
        acceptor
            .set_certificate(&certificate.build())
            .expect("server certificate should be set");
        let acceptor = acceptor.build();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let address = listener
            .local_addr()
            .expect("listener address should exist");
        let server = tokio::spawn(async move {
            let (socket, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
                .await
                .expect("group probe should connect")
                .expect("listener should accept the group probe");
            let stream = socket.into_std().expect("socket should become blocking");
            stream
                .set_nonblocking(false)
                .expect("TLS server socket should be blocking");
            acceptor
                .accept(stream)
                .expect("client should negotiate the P-256 group");
        });
        let target = Target::with_ips(
            "example.com".to_string(),
            address.port(),
            vec![address.ip()],
        )
        .expect("loopback target should be valid");

        let result = GroupTester::new(target)
            .enumerate_groups()
            .await
            .expect("group enumeration should return its probe outcomes");
        server.await.expect("TLS test server should finish");

        assert!(result.measured);
        assert!(result.details.contains("Supported key exchange groups"));
    }

    #[test]
    fn raw_group_outcome_classifies_the_server_choice() {
        use crate::protocols::pq_client_hello::{
            HelloProbeKind, HelloProbeOutcome as O, HelloProbeResult,
        };
        let hello = |outcome, group: Option<&str>| HelloProbeResult {
            kind: HelloProbeKind::GroupPreference,
            outcome,
            client_hello_bytes: 0,
            records: 1,
            alert: None,
            selected_group: group.map(str::to_string),
            detail: None,
        };
        let draft = Some("X25519Kyber768Draft00");
        assert_eq!(
            raw_group_outcome(&hello(O::ServerHello, draft), KYBER_DRAFT),
            GroupProbeOutcome::Supported
        );
        assert_eq!(
            raw_group_outcome(&hello(O::HelloRetryRequest, draft), KYBER_DRAFT),
            GroupProbeOutcome::Supported
        );
        assert_eq!(
            raw_group_outcome(&hello(O::ServerHello, Some("x25519")), KYBER_DRAFT),
            GroupProbeOutcome::NotSupported
        );
        assert_eq!(
            raw_group_outcome(&hello(O::ServerHello, None), KYBER_DRAFT),
            GroupProbeOutcome::NotSupported
        );
        assert_eq!(
            raw_group_outcome(&hello(O::Alert, None), KYBER_DRAFT),
            GroupProbeOutcome::NotSupported
        );
        assert_eq!(
            raw_group_outcome(&hello(O::Timeout, None), KYBER_DRAFT),
            GroupProbeOutcome::Inconclusive
        );
    }

    #[tokio::test]
    async fn test_group_enumeration_unreachable_target_is_not_measured() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let port = listener
            .local_addr()
            .expect("listener address should exist")
            .port();
        drop(listener);

        let target = Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().expect("valid IP")],
        )
        .expect("test assertion should succeed");
        let tester = GroupTester::new(target);

        let result = tester
            .enumerate_groups()
            .await
            .expect("test assertion should succeed");

        // Every probe fails to connect, so support is inconclusive: nothing is
        // reported supported and the result is honestly marked unmeasured.
        assert!(!result.measured);
        assert!(result.groups.iter().all(|g| !g.supported));
        assert!(result.details.contains("could not be measured"));
    }

    #[tokio::test]
    async fn test_group_enumeration_catalog_is_complete_and_classified() {
        let target = Target::with_ips(
            "localhost".to_string(),
            9,
            vec!["127.0.0.1".parse().expect("valid IP")],
        )
        .expect("test assertion should succeed");
        let tester = GroupTester::new(target);

        let result = tester
            .enumerate_groups()
            .await
            .expect("test assertion should succeed");

        // All classical EC/FFDHE groups are quantum-vulnerable; the hybrid and
        // pure ML-KEM groups are quantum-safe. This classification feeds PQC
        // readiness.
        assert_eq!(result.groups.len(), 17);
        let pq_safe: Vec<_> = result
            .groups
            .iter()
            .filter(|g| !g.quantum_vulnerable)
            .map(|g| g.name.as_str())
            .collect();
        assert_eq!(
            pq_safe,
            vec![
                "X25519Kyber768Draft00",
                "X25519MLKEM768",
                "SecP256r1MLKEM768",
                "SecP384r1MLKEM1024",
                "MLKEM512",
                "MLKEM768",
                "MLKEM1024",
            ]
        );
        assert!(
            result
                .groups
                .iter()
                .filter(|g| matches!(g.group_type, GroupType::PostQuantum))
                .all(|g| !g.quantum_vulnerable)
        );
    }

    #[test]
    fn test_group_type_serde_roundtrip() {
        let group = GroupType::PostQuantum;
        let json = serde_json::to_string(&group).expect("serialize");
        let decoded: GroupType = serde_json::from_str(&json).expect("deserialize");
        assert!(matches!(decoded, GroupType::PostQuantum));
    }

    #[test]
    fn test_group_enumeration_result_empty() {
        let result = GroupEnumerationResult {
            groups: Vec::new(),
            measured: false,
            details: String::new(),
        };
        assert!(result.groups.is_empty());
    }

    #[test]
    fn test_starttls_configuration_is_stored() {
        let target = Target::with_ips(
            "example.com".to_string(),
            443,
            vec![std::net::IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap();

        let tester = GroupTester::new(target)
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
    fn test_operational_tls_errors_are_classified_case_insensitively() {
        for error in [
            "unexpected EOF",
            "connection reset",
            "reset by peer",
            "connection refused",
            "timed out",
            "timeout",
            "connection closed",
            "shutdown while in init",
            "errno=54",
            "the operation failed due to an I/O error: Broken pipe (os error 32)",
            "Software caused connection abort (os error 53)",
        ] {
            assert!(is_operational_tls_error(error), "{error}");
        }

        assert!(!is_operational_tls_error("no shared cipher"));
        assert!(!is_operational_tls_error("unsupported protocol"));
    }

    fn loopback_target(addr: std::net::SocketAddr) -> Target {
        Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
            .expect("loopback target should be valid")
    }

    /// RFC 7919 ffdhe2048 (`openssl genpkey -genparam -algorithm DH -pkeyopt
    /// group:ffdhe2048`).
    const FFDHE2048_PEM: &[u8] = b"-----BEGIN DH PARAMETERS-----
MIIBCAKCAQEA//////////+t+FRYortKmq/cViAnPTzx2LnFg84tNpWp4TZBFGQz
+8yTnc4kmz75fS/jY2MMddj2gbICrsRhetPfHtXV/WVhJDP1H18GbtCFY2VVPe0a
87VXE15/V8k1mE8McODmi3fipona8+/och3xWKE2rec1MKzKT0g6eXq8CrGCsyT7
YdEIqUuyyOP7uWrat2DX9GgdT0Kj3jlN9K5W7edjcrsZCwenyO4KbXCeAvzhzffi
7MA0BM0oNC9hkXL+nOmFg/+OTxIy7vKBg8P+OxtMb61zO7X8vC7CIAXFjvGDfRaD
ssbzSibBsu/6iGtCOGEoXJf//////////wIBAg==
-----END DH PARAMETERS-----
";

    /// TLS 1.2 server whose only key exchange is DHE with the RFC 5114
    /// 2048-bit prime (not an RFC 7919 ffdhe group), like most DHE servers.
    fn dhe_only_custom_prime_server(connections: usize) -> std::net::SocketAddr {
        crate::utils::test_support::spawn_rsa_tls12_server(connections, |acceptor| {
            acceptor
                .set_cipher_list("DHE-RSA-AES128-GCM-SHA256")
                .expect("DHE suite");
            let dh = openssl::dh::Dh::get_2048_256().expect("RFC 5114 group");
            acceptor.set_tmp_dh(&dh).expect("DH parameters");
        })
    }

    #[tokio::test]
    async fn dhe_fallback_is_not_support_for_the_offered_curve() {
        let addr = dhe_only_custom_prime_server(3);
        let tester = GroupTester::new(loopback_target(addr));

        for group in ["P-256", "X25519", "X25519MLKEM768"] {
            assert_eq!(
                tester.probe_group(group).await,
                GroupProbeOutcome::NotSupported,
                "{group}"
            );
        }
    }

    #[tokio::test]
    async fn dhe_with_the_servers_own_prime_is_not_ffdhe_support() {
        let addr = dhe_only_custom_prime_server(1);

        let outcome = GroupTester::new(loopback_target(addr))
            .probe_group("ffdhe2048")
            .await;

        assert_eq!(outcome, GroupProbeOutcome::NotSupported);
    }

    #[tokio::test]
    async fn dhe_with_the_offered_rfc7919_prime_is_ffdhe_support() {
        let addr = crate::utils::test_support::spawn_rsa_tls12_server(2, |acceptor| {
            acceptor
                .set_cipher_list("DHE-RSA-AES128-GCM-SHA256")
                .expect("DHE suite");
            let dh = openssl::dh::Dh::params_from_pem(FFDHE2048_PEM).expect("ffdhe2048");
            acceptor.set_tmp_dh(&dh).expect("DH parameters");
        });
        let tester = GroupTester::new(loopback_target(addr));

        assert_eq!(
            tester.probe_group("ffdhe2048").await,
            GroupProbeOutcome::Supported
        );
        assert_eq!(
            tester.probe_group("ffdhe3072").await,
            GroupProbeOutcome::NotSupported
        );
    }

    #[tokio::test]
    async fn tls10_cbc_only_ecdhe_server_supports_its_curve() {
        // Legacy servers (TLS 1.0 only, ECDHE with CBC suites) were reported
        // with no group: the probe offered only TLS 1.2 AEAD suites.
        let addr = crate::utils::test_support::spawn_rsa_tls12_server(2, |acceptor| {
            acceptor
                .set_max_proto_version(Some(openssl::ssl::SslVersion::TLS1))
                .expect("TLS 1.0 only");
            acceptor
                .set_cipher_list("ECDHE-RSA-AES128-SHA:@SECLEVEL=0")
                .expect("CBC suite");
            acceptor.set_groups_list("P-384").expect("curve");
        });
        let tester = GroupTester::new(loopback_target(addr));

        assert_eq!(
            tester.probe_group("P-384").await,
            GroupProbeOutcome::Supported
        );
        assert_eq!(
            tester.probe_group("P-256").await,
            GroupProbeOutcome::NotSupported
        );
    }

    #[tokio::test]
    async fn tls12_ecdhe_with_the_offered_curve_is_support() {
        let addr = crate::utils::test_support::spawn_rsa_tls12_server(2, |acceptor| {
            acceptor
                .set_cipher_list("ECDHE-RSA-AES128-GCM-SHA256")
                .expect("ECDHE suite");
            acceptor.set_groups_list("P-256").expect("curve");
        });
        let tester = GroupTester::new(loopback_target(addr));

        assert_eq!(
            tester.probe_group("P-256").await,
            GroupProbeOutcome::Supported
        );
        assert_eq!(
            tester.probe_group("P-384").await,
            GroupProbeOutcome::NotSupported
        );
    }

    #[test]
    fn test_group_details_cover_measured_and_partial_results() {
        assert!(build_details(false, &[], &[], false).contains("could not be measured"));
        assert_eq!(
            build_details(true, &[], &["X25519MLKEM768"], true),
            "No configured key exchange group was negotiated. Not testable with the local TLS library: X25519MLKEM768. Some group probes were inconclusive (transport errors or server answers outside the offer), so the list may be incomplete."
        );
        assert_eq!(
            build_details(true, &["x25519", "ffdhe2048"], &[], false),
            "Supported key exchange groups: x25519, ffdhe2048."
        );
    }
}
