// Client Simulator - Simulates TLS connections from various clients

use crate::Result;
use crate::data::client_data::{ClientProfile, client_db};
use crate::protocols::Protocol;
use crate::utils::network::{Target, connect_with_timeout};
use rustls::ClientConfig;
use serde::{Deserialize, Serialize};
use std::str::FromStr;
use std::time::Duration;
use tokio::time::timeout;

/// Extended handshake information
#[derive(Debug, Clone)]
pub(super) struct HandshakeInfo {
    pub(super) protocol: Protocol,
    pub(super) cipher: Option<String>,
    pub(super) alpn: Option<String>,
    pub(super) key_exchange: Option<String>,
    pub(super) certificate_type: Option<String>,
    /// Why the client aborts the agreed handshake (server DH group, key size
    /// or signature outside its limits), if it does.
    pub(super) client_rejection: Option<String>,
}

/// Records whether the simulated handshake got past the server's ServerHello:
/// rustls derives (and offers to a key log) its first secret only after
/// processing it. The secrets themselves are discarded.
#[derive(Debug, Default)]
struct ServerHelloProcessed(std::sync::atomic::AtomicBool);

impl rustls::KeyLog for ServerHelloProcessed {
    fn log(&self, _label: &str, _client_random: &[u8], _secret: &[u8]) {
        self.0.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

impl ServerHelloProcessed {
    fn seen(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// How one run of a simulated handshake ended, for
/// [`crate::utils::backend_pacer::retry_resets`]: a connection that could
/// not be opened failed (opening it already waits out refusals), a reset
/// handshake was reset, a timeout got no answer, and any other outcome is
/// the server's answer.
fn handshake_run(outcome: &Result<Result<HandshakeInfo>>) -> crate::utils::backend_pacer::ProbeRun {
    use crate::utils::backend_pacer::ProbeRun;
    match outcome {
        Err(_) | Ok(Err(crate::TlsError::Timeout { .. })) => ProbeRun::Failed,
        Ok(Err(error)) if crate::utils::backend_pacer::is_connection_reset(error) => {
            ProbeRun::Reset
        }
        Ok(_) => ProbeRun::Answered,
    }
}

/// Client simulation result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientSimulationResult {
    pub client_name: String,
    pub client_id: String,
    pub success: bool,
    pub protocol: Option<Protocol>,
    pub cipher: Option<String>,
    pub error: Option<String>,
    pub handshake_time_ms: Option<u64>,
    /// ALPN protocol negotiated (e.g., "h2", "http/1.1", "h3")
    pub alpn: Option<String>,
    /// Key exchange algorithm (e.g., "ECDH x25519", "DH 2048", "RSA")
    pub key_exchange: Option<String>,
    /// Whether the cipher suite provides forward secrecy
    pub forward_secrecy: bool,
    /// Certificate type and key information (e.g., "RSA 2048 (SHA256)", "ECDSA P-256")
    pub certificate_type: Option<String>,
    /// The server rejected the simulated handshake, but the client also offers
    /// cipher suites or groups the rustls simulator cannot send, so whether
    /// the real client connects is unknown (`success` is then `false`).
    #[serde(default)]
    pub inconclusive: bool,
    /// The server negotiated with this client but refuses to finish a
    /// handshake without a client certificate (testssl.sh `clientAuth`
    /// required), so the client connects only if it has one to present.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub client_certificate_required: bool,
}

/// ecdsa-with-SHA1 (RFC 3279), which the OID registry does not name.
const ECDSA_WITH_SHA1_OID: &str = "1.2.840.10045.4.1";

/// Major client families simulated by [`ClientSimulator::simulate_popular_clients`].
/// The latest current client in each family is chosen at runtime.
const POPULAR_CLIENT_FAMILIES: &[&str] = &["chrome", "firefox", "safari", "edge", "android"];

/// Client simulator
pub struct ClientSimulator {
    target: Target,
    connect_timeout: Duration,
    read_timeout: Duration,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_server_mode: bool,
    starttls_hostname: Option<String>,
    sni_override: Option<String>,
    /// The scanned service is a mail host on implicit TLS (`--mx` port 465).
    non_http_service: bool,
    /// Chains the certificate phase validated, whose judged path a
    /// simulation served the same chain checks against the profile limits.
    validated_chains: Vec<super::profile_limits::ValidatedChain>,
    /// Rechecks the target when simulations go unanswered, so a target that
    /// went silent ends the simulations instead of each timing out.
    liveness: crate::utils::target_liveness::TargetLiveness,
}

/// The client-simulation service of a scan, as testssl.sh derives it from
/// `--starttls` (`run_client_simulation`): the protocol name, matched against
/// each profile's `service` list, where `ANY` covers every service.
fn simulation_service(
    starttls: Option<crate::starttls::StarttlsProtocol>,
    non_http_service: bool,
) -> Option<&'static str> {
    use crate::starttls::StarttlsProtocol as P;
    match starttls {
        Some(P::SMTP | P::SMTPS | P::LMTP) => Some("SMTP"),
        Some(P::POP3 | P::POP3S) => Some("POP"),
        Some(P::IMAP | P::IMAPS) => Some("IMAP"),
        Some(P::FTP | P::FTPS) => Some("FTP"),
        Some(_) => Some("ANY"),
        // `--mx` scans MX hosts; on port 465 they speak SMTP over TLS.
        None if non_http_service => Some("SMTP"),
        None => None,
    }
}

/// A profile simulates `service` when it lists it or `ANY`.
fn serves(client: &ClientProfile, service: &str) -> bool {
    client
        .services
        .iter()
        .any(|listed| listed == "ANY" || listed.eq_ignore_ascii_case(service))
}

impl ClientSimulator {
    /// Create new client simulator
    pub fn new(target: Target) -> Self {
        Self {
            target,
            connect_timeout: Duration::from_secs(10),
            read_timeout: Duration::from_secs(5),
            starttls: None,
            starttls_server_mode: false,
            starttls_hostname: None,
            sni_override: None,
            non_http_service: false,
            validated_chains: Vec::new(),
            liveness: crate::utils::target_liveness::TargetLiveness::new("client_simulation", None),
        }
    }

    /// Recheck the target with `check` once simulations go unanswered: a
    /// target found gone gets no further simulation, and
    /// [`Self::take_lost_target`] says why.
    pub(crate) fn with_liveness_check(
        mut self,
        check: crate::utils::target_liveness::LivenessCheck,
    ) -> Self {
        self.liveness =
            crate::utils::target_liveness::TargetLiveness::new("client_simulation", Some(check));
        self
    }

    /// Why the recheck found the target gone during the simulations, taken
    /// once.
    pub(crate) fn take_lost_target(&self) -> Option<crate::TlsError> {
        self.liveness.take_lost()
    }

    /// Judge the certificate limits of a simulation served one of these
    /// chains on the path the certificate validator chose for it.
    pub(crate) fn with_validated_chains(
        mut self,
        chains: Vec<super::profile_limits::ValidatedChain>,
    ) -> Self {
        self.validated_chains = chains;
        self
    }

    /// Mark the target as a mail host on implicit TLS (`--mx` on port 465).
    pub fn with_non_http_service(mut self, non_http_service: bool) -> Self {
        self.non_http_service = non_http_service;
        self
    }

    /// Use the scan's TCP connect timeout (`--connect-timeout`) and its
    /// socket timeout (`--socket-timeout`) for the STARTTLS negotiation and
    /// each simulated handshake, instead of the 10 s / 5 s defaults.
    pub fn with_timeouts(mut self, connect_timeout: Duration, read_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self.read_timeout = read_timeout;
        self
    }

    /// Send this name as TLS SNI (`--sni-name`) instead of the target host.
    ///
    /// Without an override an IP-literal target sends no SNI, like a browser.
    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni_override = sni;
        self
    }

    /// Configure STARTTLS negotiation before each simulated handshake.
    ///
    /// Plaintext-first services (SMTP/IMAP/POP3/…) must be upgraded via STARTTLS
    /// before the TLS handshake; otherwise every simulated client fails with an
    /// `InvalidContentType` record error against the plaintext greeting.
    pub fn with_starttls(
        mut self,
        protocol: Option<crate::starttls::StarttlsProtocol>,
        hostname: Option<String>,
    ) -> Self {
        self.starttls = protocol;
        self.starttls_hostname = hostname;
        self
    }

    pub fn with_starttls_hostname(mut self, hostname: Option<String>) -> Self {
        self.starttls_hostname = hostname;
        self
    }

    pub fn with_starttls_server_mode(mut self, server_mode: bool) -> Self {
        self.starttls_server_mode = server_mode;
        self
    }

    fn starttls_hostname(&self) -> &str {
        self.starttls_hostname
            .as_deref()
            .unwrap_or(&self.target.hostname)
    }

    /// Simulate all current clients
    pub async fn simulate_all_clients(&self) -> Result<Vec<ClientSimulationResult>> {
        let db = client_db()?;
        let clients = db.current_clients();
        let mut results = Vec::new();

        for client in clients {
            let result = self.simulate_client(client).await;
            results.push(result);
        }

        Ok(results)
    }

    /// Simulate a specific client profile
    async fn simulate_client(&self, client: &ClientProfile) -> ClientSimulationResult {
        let start = std::time::Instant::now();

        if let Some(reason) = Self::rustls_unusable_reason(client) {
            return self.replay_captured_hello(client, reason, start).await;
        }
        let progress = std::sync::Arc::new(ServerHelloProcessed::default());
        let addr = match self.target_addr() {
            Ok(addr) => addr,
            Err(error) => return Self::failed_result(client, error.to_string(), false),
        };
        // A hello the server resets is sent again while the backend
        // throttles (see `crate::utils::backend_pacer`).
        let outcome = crate::utils::backend_pacer::retry_resets(addr, handshake_run, || {
            self.try_connect_as_client(addr, client, progress.clone())
        })
        .await;
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(error) => return Self::transport_failure(client, &error, "connect"),
        };
        match outcome {
            Ok(handshake_info) => Self::handshake_result(client, handshake_info, start),
            Err(e) if progress.seen() => {
                // The server accepted the offer and failed the handshake
                // after its ServerHello (e.g. no signature scheme for its
                // key): a replay, which stops at the ServerHello in TLS 1.3,
                // would report that refused handshake as a success.
                #[rustfmt::skip]
                tracing::debug!(event_name = "client_sim.failed_after_server_hello", client = %client.short_id, "Simulated handshake failed after the ServerHello; captured ClientHello not replayed");
                Self::failed_result(client, e.to_string(), false)
            }
            Err(e) if Self::handshake_unanswered(addr, &e) => {
                Self::transport_failure(client, &e, "handshake")
            }
            Err(e) => match Self::unemulated_rejection(client, &e) {
                Some(reason) => self.replay_captured_hello(client, reason, start).await,
                None => Self::failed_result(client, e.to_string(), false),
            },
        }
    }

    /// Profiles rustls cannot simulate, so only their captured ClientHello
    /// can be sent: the highest protocol is TLS 1.1 or older (IE 8, Java 7),
    /// or the client shares no cipher suite or group with rustls (Safari 5-8,
    /// CBC only). The reason is reported (inconclusive) when that capture is
    /// unusable.
    fn rustls_unusable_reason(client: &ClientProfile) -> Option<String> {
        if let Ok(Some(
            highest @ (Protocol::SSLv2 | Protocol::SSLv3 | Protocol::TLS10 | Protocol::TLS11),
        )) = Self::parse_highest_protocol(client.highest_protocol.as_deref())
        {
            return Some(format!(
                "Inconclusive: this client's highest protocol is {highest}, which the rustls simulator cannot offer, and its captured ClientHello cannot be replayed"
            ));
        }
        let gap = super::profile_crypto::rustls_offer_gap(client)?;
        Some(format!(
            "Inconclusive: this client {gap}, and its captured ClientHello cannot be replayed"
        ))
    }

    /// The server gave no answer to the simulated handshake: it timed out,
    /// or a throttling backend still reset it after its runs (the limiter's
    /// reset, not the server's).
    fn handshake_unanswered(addr: std::net::SocketAddr, error: &crate::TlsError) -> bool {
        matches!(error, crate::TlsError::Timeout { .. })
            || (crate::utils::backend_pacer::is_connection_reset(error)
                && crate::utils::backend_pacer::resets_throttled(addr))
    }

    /// A simulation the transport cut short: whether the client connects is
    /// unknown, not "cannot connect".
    fn transport_failure(
        client: &ClientProfile,
        error: &crate::TlsError,
        stage: &str,
    ) -> ClientSimulationResult {
        #[rustfmt::skip]
        tracing::debug!(event_name = "client_sim.transport_failed", client = %client.short_id, stage, error_code = error.observability_code(), outcome = "inconclusive", "Simulated handshake failed in transport; result inconclusive");
        Self::failed_result(
            client,
            format!("Inconclusive: the simulated handshake failed in transport ({stage}: {error})"),
            true,
        )
    }

    fn failed_result(
        client: &ClientProfile,
        error: String,
        inconclusive: bool,
    ) -> ClientSimulationResult {
        ClientSimulationResult {
            client_name: client.name.clone(),
            client_id: client.short_id.clone(),
            success: false,
            protocol: None,
            cipher: None,
            error: Some(error),
            handshake_time_ms: None,
            alpn: None,
            key_exchange: None,
            forward_secrecy: false,
            certificate_type: None,
            inconclusive,
            client_certificate_required: false,
        }
    }

    fn handshake_result(
        client: &ClientProfile,
        handshake_info: HandshakeInfo,
        start: std::time::Instant,
    ) -> ClientSimulationResult {
        if let Some(reason) = handshake_info.client_rejection {
            #[rustfmt::skip]
            tracing::debug!(event_name = "client_sim.certificate_rejected", client = %client.short_id, reason = %reason, "Client profile rejects the server's handshake parameters");
            return ClientSimulationResult {
                key_exchange: handshake_info.key_exchange,
                certificate_type: handshake_info.certificate_type,
                ..Self::failed_result(client, reason, false)
            };
        }
        let has_fs = Self::cipher_has_forward_secrecy(handshake_info.cipher.as_deref());
        ClientSimulationResult {
            client_name: client.name.clone(),
            client_id: client.short_id.clone(),
            success: true,
            protocol: Some(handshake_info.protocol),
            cipher: handshake_info.cipher,
            error: None,
            handshake_time_ms: Some(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)),
            alpn: handshake_info.alpn,
            key_exchange: handshake_info.key_exchange,
            forward_secrecy: has_fs,
            certificate_type: handshake_info.certificate_type,
            inconclusive: false,
            client_certificate_required: false,
        }
    }

    /// The server refused the rustls ClientHello and the profile offers more
    /// than rustls can send: replay the client's captured ClientHello so the
    /// server answers what the real client offers. The result stays
    /// inconclusive (`unemulated`) only without a usable capture or when the
    /// replay fails in transport.
    async fn replay_captured_hello(
        &self,
        client: &ClientProfile,
        unemulated: String,
        start: std::time::Instant,
    ) -> ClientSimulationResult {
        let sni = self
            .sni_override
            .as_deref()
            .unwrap_or(&self.target.hostname);
        let sni = (client.uses_sni && sni.parse::<std::net::IpAddr>().is_err()).then_some(sni);
        let Some(hello) = super::raw_hello::captured_client_hello(client, sni) else {
            return Self::failed_result(client, unemulated, true);
        };
        let outcome = match self.replay_paced(&hello).await {
            Ok(flight) => super::raw_hello::evaluate(client, flight, &self.validated_chains),
            Err(error) => Err(error),
        };
        match outcome {
            Ok(super::raw_hello::RawOutcome::Handshake(info)) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "client_sim.captured_hello_replayed", client = %client.short_id, outcome = "negotiated", "Captured ClientHello replay negotiated");
                Self::handshake_result(client, info, start)
            }
            Ok(super::raw_hello::RawOutcome::Refused(reason)) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "client_sim.captured_hello_replayed", client = %client.short_id, outcome = "refused", reason = %reason, "Captured ClientHello replay refused");
                Self::failed_result(client, reason, false)
            }
            Err(error) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "client_sim.captured_hello_failed", client = %client.short_id, error_code = error.observability_code(), "Captured ClientHello replay failed; result inconclusive");
                Self::failed_result(
                    client,
                    format!(
                        "{unemulated}; replaying the client's captured ClientHello failed: {error}"
                    ),
                    true,
                )
            }
        }
    }

    /// Replay `hello`, sending it again while the backend throttles (see
    /// `crate::utils::backend_pacer`). A reset the server sends itself
    /// refuses the hello; one a throttling backend kept fails the replay.
    async fn replay_paced(&self, hello: &[u8]) -> Result<super::raw_flight::RawFlight> {
        use crate::utils::backend_pacer;
        let addr = self.target_addr()?;
        let flight = backend_pacer::retry_resets(addr, backend_pacer::error_run, || {
            self.exchange_captured_hello(addr, hello)
        })
        .await;
        match flight {
            Err(error)
                if backend_pacer::is_connection_reset(&error)
                    && !backend_pacer::resets_throttled(addr) =>
            {
                Ok(super::raw_flight::RawFlight::Closed)
            }
            flight => flight,
        }
    }

    async fn exchange_captured_hello(
        &self,
        addr: std::net::SocketAddr,
        hello: &[u8],
    ) -> Result<super::raw_flight::RawFlight> {
        use tokio::io::AsyncWriteExt;
        let mut stream = self.open_stream(addr).await?;
        timeout(self.read_timeout, async {
            stream.write_all(hello).await?;
            super::raw_flight::read_flight(&mut stream).await
        })
        .await?
    }

    /// Explain a handshake the server rejected when the profile also offers
    /// suites/groups the rustls simulator cannot send: the server may accept
    /// only those (e.g. CBC or DHE suites), so the real client may connect.
    fn unemulated_rejection(client: &ClientProfile, error: &crate::TlsError) -> Option<String> {
        let crate::TlsError::IoError { source } = error else {
            return None;
        };
        if !Self::is_server_rejection(source) {
            return None;
        }
        let missing = super::profile_crypto::unemulated_offers(client);
        let example = missing.first()?;
        #[rustfmt::skip]
        tracing::debug!(event_name = "client_sim.unemulated_rejection", client = %client.short_id, unemulated = missing.len(), "Client simulation inconclusive");
        Some(format!(
            "Inconclusive: server rejected the simulated handshake ({source}); this client also offers {} cipher suite(s)/group(s) the simulator cannot send (e.g. {example}), so the real client may still connect",
            missing.len()
        ))
    }

    /// Whether a handshake I/O error is the server refusing the offered
    /// parameters (handshake_failure / insufficient_security alert, or closing
    /// the connection mid-handshake) rather than a version or transport issue.
    fn is_server_rejection(error: &std::io::Error) -> bool {
        use rustls::AlertDescription;
        match error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        {
            Some(rustls::Error::AlertReceived(alert)) => matches!(
                alert,
                AlertDescription::HandshakeFailure | AlertDescription::InsufficientSecurity
            ),
            Some(_) => false,
            None => matches!(
                error.kind(),
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
            ),
        }
    }

    /// The address simulations connect to.
    fn target_addr(&self) -> Result<std::net::SocketAddr> {
        self.target
            .socket_addrs()
            .first()
            .copied()
            .ok_or(crate::TlsError::NoSocketAddresses)
    }

    /// TCP connection to the target, upgraded via STARTTLS when configured.
    async fn open_stream(&self, addr: std::net::SocketAddr) -> Result<tokio::net::TcpStream> {
        // Connect TCP
        let mut stream = connect_with_timeout(addr, self.connect_timeout, None).await?;

        // Upgrade plaintext-first services via STARTTLS before the handshake.
        if let Some(starttls_proto) = self.starttls {
            let negotiator = crate::starttls::protocols::get_negotiator(
                starttls_proto,
                self.starttls_hostname().to_string(),
                self.starttls_server_mode,
            );
            crate::starttls::protocols::negotiate_starttls_paced(
                addr,
                negotiator.as_ref(),
                &mut stream,
                self.read_timeout,
            )
            .await
            .map_err(|e| crate::TlsError::StarttlsError {
                protocol: starttls_proto.to_string(),
                details: format!("STARTTLS negotiation failed before client simulation: {e}"),
            })?;
        }

        Ok(stream)
    }

    /// Try to connect as a specific client: the outer error is a connection
    /// that could not be opened, the inner one the handshake's outcome.
    async fn try_connect_as_client(
        &self,
        addr: std::net::SocketAddr,
        client: &ClientProfile,
        progress: std::sync::Arc<ServerHelloProcessed>,
    ) -> Result<Result<HandshakeInfo>> {
        let stream = self.open_stream(addr).await?;
        Ok(self.handshake_as_client(stream, client, progress).await)
    }

    async fn handshake_as_client(
        &self,
        stream: tokio::net::TcpStream,
        client: &ClientProfile,
        progress: std::sync::Arc<ServerHelloProcessed>,
    ) -> Result<HandshakeInfo> {
        // Use rustls with client-specific configuration
        use std::sync::Arc;
        use tokio_rustls::TlsConnector;

        // Build TLS config based on client profile
        let mut config = self.build_client_config(client)?;
        config.key_log = progress;
        let connector = TlsConnector::from(Arc::new(config));

        // Connect with TLS
        let sni = self
            .sni_override
            .as_deref()
            .unwrap_or(&self.target.hostname);
        let domain = crate::utils::network::server_name_for_hostname(sni)?;

        let tls_stream = timeout(self.read_timeout, connector.connect(domain, stream)).await??;

        // Get connection info
        let (_io, connection) = tls_stream.into_inner();

        // Extract protocol version
        let protocol = Self::protocol_from_version(connection.protocol_version())?;

        // Extract negotiated cipher suite
        let cipher_suite = connection.negotiated_cipher_suite().map(|cs| {
            // Convert rustls cipher suite to human-readable name
            Self::format_cipher_suite(cs.suite())
        });

        // Extract ALPN protocol
        let alpn = connection
            .alpn_protocol()
            .map(Self::parse_alpn_protocol)
            .transpose()?;

        // Prefer the actual negotiated key-exchange group; only fall back to the
        // cipher-suite heuristic (which guesses the client's first curve) when
        // rustls cannot report it (e.g. static-RSA TLS 1.2). Using the client's
        // preferred curve misreports the handshake whenever the server picks a
        // different group (no x25519 support, HelloRetryRequest, etc.).
        let key_exchange = Self::resolve_key_exchange(
            connection
                .negotiated_key_exchange_group()
                .map(|kx| format!("ECDH {:?}", kx.name())),
            connection.negotiated_cipher_suite().as_ref(),
            &client.curves,
        );

        // Extract certificate information
        let peer_certificates = connection.peer_certificates().unwrap_or(&[]);
        let certificate_type = peer_certificates
            .first()
            .and_then(|cert| Self::extract_certificate_info(cert));
        let client_rejection = super::profile_limits::certificate_rejection(
            client,
            peer_certificates,
            &self.validated_chains,
        )?;

        Ok(HandshakeInfo {
            protocol,
            cipher: cipher_suite,
            alpn,
            key_exchange,
            certificate_type,
            client_rejection,
        })
    }

    fn protocol_from_version(version: Option<rustls::ProtocolVersion>) -> Result<Protocol> {
        match version {
            Some(rustls::ProtocolVersion::TLSv1_3) => Ok(Protocol::TLS13),
            Some(rustls::ProtocolVersion::TLSv1_2) => Ok(Protocol::TLS12),
            Some(rustls::ProtocolVersion::TLSv1_1) => Ok(Protocol::TLS11),
            Some(rustls::ProtocolVersion::TLSv1_0) => Ok(Protocol::TLS10),
            Some(other) => Err(crate::TlsError::InvalidHandshake {
                details: format!("Unsupported negotiated protocol version: {other:?}"),
            }),
            None => Err(crate::TlsError::InvalidHandshake {
                details: "TLS handshake completed without negotiated protocol version".to_string(),
            }),
        }
    }

    fn resolve_key_exchange(
        negotiated_group: Option<String>,
        cipher_suite: Option<&rustls::SupportedCipherSuite>,
        curves: &[String],
    ) -> Option<String> {
        negotiated_group
            .or_else(|| cipher_suite.and_then(|cs| Self::extract_key_exchange(cs, curves)))
    }

    /// Format cipher suite to human-readable name
    fn format_cipher_suite(suite: rustls::CipherSuite) -> String {
        // Map rustls cipher suite IDs to standard names
        match suite {
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 => "TLS_AES_128_GCM_SHA256".to_string(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384 => "TLS_AES_256_GCM_SHA384".to_string(),
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => {
                "TLS_CHACHA20_POLY1305_SHA256".to_string()
            }
            _ => format!("{:?}", suite),
        }
    }

    fn cipher_has_forward_secrecy(cipher: Option<&str>) -> bool {
        cipher
            .map(|name| {
                name.contains("ECDHE")
                    || name.contains("DHE")
                    || name.starts_with("TLS_AES")
                    || name.starts_with("TLS_CHACHA20")
            })
            .unwrap_or(false)
    }

    /// Extract key exchange algorithm from cipher suite and client curves
    fn extract_key_exchange(
        cipher_suite: &rustls::SupportedCipherSuite,
        curves: &[String],
    ) -> Option<String> {
        // For TLS 1.3, key exchange is always ECDHE with the first supported curve
        if matches!(
            cipher_suite.suite(),
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
                | rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        ) {
            // Use first curve from client profile, or default to x25519
            let curve = curves.first().map(|c| c.as_str()).unwrap_or("x25519");
            return Some(format!("ECDH {}", curve));
        }

        // For TLS 1.2 and earlier, extract from cipher suite name
        let suite_name = format!("{:?}", cipher_suite.suite());
        Self::key_exchange_from_cipher_name(&suite_name, curves)
    }

    fn key_exchange_from_cipher_name(suite_name: &str, curves: &[String]) -> Option<String> {
        if suite_name.contains("ECDHE") {
            let curve = curves.first().map(|c| c.as_str()).unwrap_or("secp256r1");
            Some(format!("ECDH {}", curve))
        } else if suite_name.contains("DHE") {
            Some("DHE".to_string())
        } else if suite_name.contains("RSA") {
            Some("RSA".to_string())
        } else {
            None
        }
    }

    /// Extract certificate type and key information
    pub(super) fn extract_certificate_info(
        cert: &rustls_pki_types::CertificateDer,
    ) -> Option<String> {
        use x509_parser::prelude::*;

        // Parse X.509 certificate
        let parsed = X509Certificate::from_der(cert.as_ref());
        if let Ok((_, cert)) = parsed {
            // Get public key algorithm
            let key_algo = &cert.public_key().algorithm.algorithm;

            // Get signature algorithm
            let sig_algo = &cert.signature_algorithm.algorithm;

            // Determine key type and size
            let key_info = if key_algo == &x509_parser::oid_registry::OID_PKCS1_RSAENCRYPTION {
                // RSA key — use parsed() for accurate key size (modulus bit length)
                let key_size = match cert.public_key().parsed() {
                    Ok(x509_parser::public_key::PublicKey::RSA(rsa)) => rsa.key_size(),
                    _ => cert.public_key().subject_public_key.data.len() * 8,
                };
                format!("RSA {}", key_size)
            } else if key_algo == &x509_parser::oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY {
                // EC public-key parsing is infallible for this algorithm OID:
                // x509-parser wraps the bit-string bytes as an ECPoint directly.
                // Use that same point parser to classify supported coordinate sizes.
                let key_size = x509_parser::public_key::ECPoint::from(
                    cert.public_key().subject_public_key.data.as_ref(),
                )
                .key_size();
                let curve_name = match key_size {
                    // The parser reports byte-rounded sizes, so P-521 is 528 bits.
                    256 => "P-256",
                    384 => "P-384",
                    528 => "P-521",
                    other => {
                        #[rustfmt::skip]
                        tracing::debug!(event_name = "certificate.public_key.ec_size.unknown", key_size_bits = other, "Unrecognized EC public key size");
                        "unknown curve"
                    }
                };
                format!("ECDSA {}", curve_name)
            } else if key_algo == &x509_parser::oid_registry::OID_SIG_ED25519 {
                "Ed25519".to_string()
            } else if key_algo == &x509_parser::oid_registry::OID_SIG_ED448 {
                "Ed448".to_string()
            } else {
                "Unknown".to_string()
            };

            // Determine signature hash
            let hash = if sig_algo == &x509_parser::oid_registry::OID_PKCS1_SHA256WITHRSA
                || sig_algo == &x509_parser::oid_registry::OID_SIG_ECDSA_WITH_SHA256
            {
                "SHA256"
            } else if sig_algo == &x509_parser::oid_registry::OID_PKCS1_SHA384WITHRSA
                || sig_algo == &x509_parser::oid_registry::OID_SIG_ECDSA_WITH_SHA384
            {
                "SHA384"
            } else if sig_algo == &x509_parser::oid_registry::OID_PKCS1_SHA512WITHRSA
                || sig_algo == &x509_parser::oid_registry::OID_SIG_ECDSA_WITH_SHA512
            {
                "SHA512"
            } else if sig_algo == &x509_parser::oid_registry::OID_PKCS1_SHA1WITHRSA
                || sig_algo == &x509_parser::oid_registry::OID_SHA1_WITH_RSA
                || sig_algo.to_id_string() == ECDSA_WITH_SHA1_OID
            {
                "SHA1"
            } else if sig_algo == &x509_parser::oid_registry::OID_SIG_ED25519 {
                "Ed25519"
            } else if sig_algo == &x509_parser::oid_registry::OID_SIG_ED448 {
                "Ed448"
            } else {
                "Unknown"
            };

            Some(format!("{} ({})", key_info, hash))
        } else {
            None
        }
    }

    /// Build rustls ClientConfig based on client profile
    fn build_client_config(&self, client: &ClientProfile) -> Result<ClientConfig> {
        // Parse TLS version preference
        let versions = match Self::parse_highest_protocol(client.highest_protocol.as_deref())? {
            Some(Protocol::TLS13) => vec![&rustls::version::TLS13, &rustls::version::TLS12],
            Some(Protocol::TLS12) => vec![&rustls::version::TLS12],
            Some(Protocol::TLS11 | Protocol::TLS10 | Protocol::SSLv3 | Protocol::SSLv2) => {
                return Err(crate::TlsError::InvalidInput {
                    message: format!(
                        "Client profile '{}' uses {}, which is not supported by rustls client simulation",
                        client.short_id,
                        client.highest_protocol.as_deref().unwrap_or("unknown")
                    ),
                });
            }
            Some(Protocol::QUIC) => {
                return Err(crate::TlsError::InvalidInput {
                    message: format!(
                        "Client profile '{}' uses QUIC, which is not supported by rustls TLS simulation",
                        client.short_id
                    ),
                });
            }
            _ => vec![&rustls::version::TLS13, &rustls::version::TLS12], // Default
        };

        // Handshake simulation reports the protocol/cipher a client would
        // negotiate; it must work on hosts with expired/self-signed/untrusted
        // certificates too (certificate trust is assessed and reported
        // separately). A verifying config would instead surface a cert error
        // for every such host, masking the negotiated handshake — matching the
        // behaviour of SSL Labs' handshake simulation.
        let mut config = super::profile_crypto::profile_client_config(client, &versions)?;
        config.enable_sni = client.uses_sni;
        // Offer the client's own ALPN list so ALPN-selecting or ALPN-enforcing
        // servers answer as they would the real client.
        config.alpn_protocols = super::profile_alpn::profile_alpn_protocols(client);
        Ok(config)
    }

    pub(super) fn parse_highest_protocol(value: Option<&str>) -> Result<Option<Protocol>> {
        let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
            return Ok(None);
        };

        if let Some(hex) = value
            .strip_prefix("0x")
            .or_else(|| value.strip_prefix("0X"))
        {
            let raw = u16::from_str_radix(hex, 16).map_err(|e| crate::TlsError::InvalidInput {
                message: format!("Invalid TLS protocol version '{value}': {e}"),
            })?;
            let protocol = match raw {
                0x0002 => Protocol::SSLv2,
                0x0300 => Protocol::SSLv3,
                0x0301 => Protocol::TLS10,
                0x0302 => Protocol::TLS11,
                0x0303 => Protocol::TLS12,
                0x0304 => Protocol::TLS13,
                _ => {
                    return Err(crate::TlsError::InvalidInput {
                        message: format!("Unknown TLS protocol version '{value}'"),
                    });
                }
            };
            return Ok(Some(protocol));
        }

        Protocol::from_str(value)
            .map(Some)
            .map_err(|e| crate::TlsError::InvalidInput { message: e })
    }

    pub(super) fn parse_alpn_protocol(bytes: &[u8]) -> Result<String> {
        String::from_utf8(bytes.to_vec()).map_err(|error| crate::TlsError::InvalidHandshake {
            details: format!("Invalid negotiated ALPN protocol: {}", error),
        })
    }

    /// Simulate popular clients (subset)
    ///
    /// Selects the most recent client per major family from the bundled
    /// database rather than hard-coding version IDs, which previously drifted
    /// out of sync with the data file and matched nothing (zero clients
    /// simulated).
    ///
    /// A STARTTLS or mail scan simulates, as testssl.sh does, every current
    /// client of that service (or of `ANY` service) instead: browsers do not
    /// speak SMTP, IMAP or PostgreSQL, and a server enforcing its own ALPN
    /// (PostgreSQL 17) refuses their `h2` offer.
    pub async fn simulate_popular_clients(&self) -> Result<Vec<ClientSimulationResult>> {
        let db = client_db()?;
        let clients: Vec<&ClientProfile> =
            match simulation_service(self.starttls, self.non_http_service) {
                Some(service) => db
                    .current_clients()
                    .into_iter()
                    .filter(|client| serves(client, service))
                    .collect(),
                None => POPULAR_CLIENT_FAMILIES
                    .iter()
                    .filter_map(|family| db.latest_by_family(family))
                    .collect(),
            };
        let mut results = Vec::new();
        for client in clients {
            // A target found gone gets no further simulation.
            if self.liveness.is_lost() {
                break;
            }
            let result = self.simulate_client(client).await;
            self.liveness
                .finished("client_simulation", result.inconclusive)
                .await;
            results.push(result);
        }
        Ok(results)
    }
}

/// How a simulation the server answered, but that it refuses to finish
/// without a client certificate, is reported.
pub const CLIENT_CERTIFICATE_REQUIRED: &str = "Client certificate required";

impl ClientSimulationResult {
    /// Check if connection was successful
    pub fn is_success(&self) -> bool {
        self.success
    }

    /// `Client certificate required` for a handshake the server negotiated
    /// but refuses to complete without a client certificate.
    pub fn client_certificate_note(&self) -> Option<&'static str> {
        (self.success && self.client_certificate_required).then_some(CLIENT_CERTIFICATE_REQUIRED)
    }

    /// Get summary string
    pub fn summary(&self) -> String {
        if self.success {
            format!(
                "{} - ✓ {} / {}{}",
                self.client_name,
                self.protocol
                    .as_ref()
                    .map(|p| p.to_string())
                    .unwrap_or_default(),
                self.cipher.as_ref().unwrap_or(&"Unknown".to_string()),
                self.client_certificate_note()
                    .map(|note| format!(" ({note})"))
                    .unwrap_or_default()
            )
        } else {
            format!(
                "{} - ✗ {}",
                self.client_name,
                self.error
                    .as_ref()
                    .unwrap_or(&"Connection failed".to_string())
            )
        }
    }
}

#[cfg(test)]
#[path = "simulator_coverage_tests.rs"]
mod coverage_tests;

#[cfg(test)]
#[path = "profile_offer_tests.rs"]
mod profile_offer_tests;

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::io::AsyncWriteExt;

    const SAMPLE_TLS13_SUITES: &str =
        "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256";
    const SAMPLE_TLS12_SUITES: &str = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305";

    fn sample_profile(highest_protocol: Option<&str>) -> ClientProfile {
        ClientProfile {
            name: "Test Client".to_string(),
            short_id: "test".to_string(),
            cipher_string: Some(SAMPLE_TLS12_SUITES.to_string()),
            tls13_ciphers: Some(SAMPLE_TLS13_SUITES.to_string()),
            uses_sni: true,
            warning: None,
            handshake_bytes: None,
            protocol_flags: vec![],
            tls_version: None,
            lowest_protocol: None,
            highest_protocol: highest_protocol.map(str::to_string),
            services: vec![],
            min_dh_bits: None,
            max_dh_bits: None,
            min_rsa_bits: None,
            max_rsa_bits: None,
            min_ecdsa_bits: None,
            curves: vec!["x25519".to_string()],
            requires_sha2: false,
            current: true,
        }
    }

    fn sample_simulator() -> ClientSimulator {
        let target = Target::with_ips(
            "localhost".to_string(),
            443,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .unwrap();
        ClientSimulator::new(target)
    }

    #[test]
    fn test_client_simulation_result_summary() {
        let result = ClientSimulationResult {
            client_name: "Chrome 120".to_string(),
            inconclusive: false,
            client_certificate_required: false,
            client_id: "chrome_120".to_string(),
            success: true,
            protocol: Some(Protocol::TLS13),
            cipher: Some("TLS_AES_128_GCM_SHA256".to_string()),
            error: None,
            handshake_time_ms: Some(150),
            alpn: Some("h2".to_string()),
            key_exchange: Some("ECDH x25519".to_string()),
            forward_secrecy: true,
            certificate_type: Some("RSA 2048 (SHA256)".to_string()),
        };

        let summary = result.summary();
        assert!(summary.contains("Chrome 120"));
        assert!(summary.contains("✓"));
        assert_eq!(result.client_certificate_note(), None);

        let needs_certificate = ClientSimulationResult {
            client_certificate_required: true,
            ..result
        };
        assert_eq!(
            needs_certificate.client_certificate_note(),
            Some(CLIENT_CERTIFICATE_REQUIRED)
        );
        assert!(
            needs_certificate
                .summary()
                .ends_with("TLS_AES_128_GCM_SHA256 (Client certificate required)")
        );
    }

    #[test]
    fn test_failed_simulation_result() {
        let result = ClientSimulationResult {
            client_name: "Old Client".to_string(),
            inconclusive: false,
            client_certificate_required: false,
            client_id: "old_client".to_string(),
            success: false,
            protocol: None,
            cipher: None,
            error: Some("TLS version not supported".to_string()),
            handshake_time_ms: None,
            alpn: None,
            key_exchange: None,
            forward_secrecy: false,
            certificate_type: None,
        };

        let summary = result.summary();
        assert!(summary.contains("✗"));
        assert!(summary.contains("TLS version not supported"));
    }

    #[test]
    fn test_simulation_summaries_use_fallbacks_for_missing_details() {
        let success = ClientSimulationResult {
            client_name: "Client".to_string(),
            inconclusive: false,
            client_certificate_required: false,
            client_id: "client".to_string(),
            success: true,
            protocol: None,
            cipher: None,
            error: None,
            handshake_time_ms: None,
            alpn: None,
            key_exchange: None,
            forward_secrecy: false,
            certificate_type: None,
        };
        let failure = ClientSimulationResult {
            success: false,
            ..success.clone()
        };

        assert!(success.is_success());
        assert!(!failure.is_success());
        assert_eq!(success.summary(), "Client - ✓  / Unknown");
        assert_eq!(failure.summary(), "Client - ✗ Connection failed");
    }

    #[test]
    fn test_format_cipher_suite_known_tls13() {
        let name =
            ClientSimulator::format_cipher_suite(rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
        assert_eq!(name, "TLS_AES_128_GCM_SHA256");
    }

    #[test]
    fn test_format_cipher_suite_tls13_chacha20() {
        let name = ClientSimulator::format_cipher_suite(
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        );
        assert_eq!(name, "TLS_CHACHA20_POLY1305_SHA256");
    }

    #[test]
    fn test_parse_alpn_protocol_rejects_invalid_utf8() {
        let err = ClientSimulator::parse_alpn_protocol(&[0xff, 0xfe]).unwrap_err();
        assert!(err.to_string().contains("Invalid negotiated ALPN protocol"));
    }

    #[test]
    fn test_format_cipher_suite_tls12_debug() {
        let name = ClientSimulator::format_cipher_suite(
            rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        );
        assert_eq!(name, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
    }

    #[test]
    fn protocol_from_version_maps_supported_versions_and_rejects_others() {
        for (version, protocol) in [
            (rustls::ProtocolVersion::TLSv1_3, Protocol::TLS13),
            (rustls::ProtocolVersion::TLSv1_2, Protocol::TLS12),
            (rustls::ProtocolVersion::TLSv1_1, Protocol::TLS11),
            (rustls::ProtocolVersion::TLSv1_0, Protocol::TLS10),
        ] {
            assert_eq!(
                ClientSimulator::protocol_from_version(Some(version)).unwrap(),
                protocol
            );
        }

        let unsupported =
            ClientSimulator::protocol_from_version(Some(rustls::ProtocolVersion::DTLSv1_2))
                .unwrap_err();
        assert!(
            unsupported
                .to_string()
                .contains("Unsupported negotiated protocol")
        );

        let missing = ClientSimulator::protocol_from_version(None).unwrap_err();
        assert!(
            missing
                .to_string()
                .contains("without negotiated protocol version")
        );
    }

    #[test]
    fn key_exchange_resolution_prefers_negotiated_group_then_uses_cipher_fallback() {
        let cipher =
            &crate::utils::rustls_provider::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
        let curves = vec!["secp384r1".to_string()];

        assert_eq!(
            ClientSimulator::resolve_key_exchange(
                Some("ECDH x25519".to_string()),
                Some(cipher),
                &curves
            )
            .as_deref(),
            Some("ECDH x25519")
        );
        assert_eq!(
            ClientSimulator::resolve_key_exchange(None, Some(cipher), &curves).as_deref(),
            Some("ECDH secp384r1")
        );
        assert_eq!(
            ClientSimulator::resolve_key_exchange(None, None, &curves),
            None
        );
    }

    #[test]
    fn key_exchange_cipher_name_fallback_covers_dhe_rsa_and_unknown() {
        assert_eq!(
            ClientSimulator::key_exchange_from_cipher_name(
                "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
                &[]
            )
            .as_deref(),
            Some("DHE")
        );
        assert_eq!(
            ClientSimulator::key_exchange_from_cipher_name("TLS_RSA_WITH_AES_128_GCM_SHA256", &[])
                .as_deref(),
            Some("RSA")
        );
        assert_eq!(
            ClientSimulator::key_exchange_from_cipher_name("TLS_PSK_WITH_AES_128_GCM_SHA256", &[]),
            None
        );
        assert_eq!(
            ClientSimulator::key_exchange_from_cipher_name(
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                &[]
            )
            .as_deref(),
            Some("ECDH secp256r1")
        );
    }

    #[test]
    fn test_cipher_forward_secrecy_classification_covers_supported_names() {
        for cipher in [
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_AES_128_GCM_SHA256",
            "TLS_CHACHA20_POLY1305_SHA256",
        ] {
            assert!(
                ClientSimulator::cipher_has_forward_secrecy(Some(cipher)),
                "{cipher}"
            );
        }

        assert!(!ClientSimulator::cipher_has_forward_secrecy(Some(
            "TLS_RSA_WITH_AES_128_GCM_SHA256"
        )));
        assert!(!ClientSimulator::cipher_has_forward_secrecy(None));
    }

    #[test]
    fn test_extract_key_exchange_tls13_uses_curve() {
        let curves = vec!["x25519".to_string()];
        let kex = ClientSimulator::extract_key_exchange(
            &crate::utils::rustls_provider::cipher_suite::TLS13_AES_128_GCM_SHA256,
            &curves,
        );
        assert_eq!(kex.as_deref(), Some("ECDH x25519"));
    }

    #[test]
    fn test_extract_key_exchange_tls13_defaults_curve() {
        let kex = ClientSimulator::extract_key_exchange(
            &crate::utils::rustls_provider::cipher_suite::TLS13_AES_256_GCM_SHA384,
            &[],
        );
        assert_eq!(kex.as_deref(), Some("ECDH x25519"));
    }

    #[test]
    fn test_starttls_hostname_prefers_override() {
        let simulator = sample_simulator()
            .with_starttls_hostname(Some("xmpp.example.com".into()))
            .with_starttls_server_mode(true);
        assert_eq!(simulator.starttls_hostname(), "xmpp.example.com");
        assert!(simulator.starttls_server_mode);
    }

    #[test]
    fn test_starttls_hostname_falls_back_to_target() {
        let simulator = sample_simulator();
        assert_eq!(simulator.starttls_hostname(), "localhost");
    }

    #[test]
    fn test_extract_key_exchange_tls12_ecdhe() {
        let curves = vec!["secp256r1".to_string()];
        let kex = ClientSimulator::extract_key_exchange(
            &crate::utils::rustls_provider::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            &curves,
        );
        assert_eq!(kex.as_deref(), Some("ECDH secp256r1"));
    }

    #[test]
    fn test_extract_certificate_info_ecdsa() {
        let _ = crate::utils::rustls_provider::install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = rustls_pki_types::CertificateDer::from(cert.cert.der().as_ref().to_vec());
        let info = ClientSimulator::extract_certificate_info(&cert_der).unwrap();
        assert_eq!(info, "ECDSA P-256 (SHA256)");
    }

    #[test]
    fn test_extract_certificate_info_rsa_key_and_sha256() {
        let key =
            openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
        let mut name = openssl::x509::X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "rsa.example.test").unwrap();
        let name = name.build();

        let mut builder = openssl::x509::X509::builder().unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(openssl::asn1::Asn1Time::days_from_now(0).unwrap().as_ref())
            .unwrap();
        builder
            .set_not_after(openssl::asn1::Asn1Time::days_from_now(1).unwrap().as_ref())
            .unwrap();
        builder
            .sign(&key, openssl::hash::MessageDigest::sha256())
            .unwrap();
        let cert_der = rustls_pki_types::CertificateDer::from(builder.build().to_der().unwrap());

        assert_eq!(
            ClientSimulator::extract_certificate_info(&cert_der).as_deref(),
            Some("RSA 2048 (SHA256)")
        );
    }

    #[test]
    fn test_extract_certificate_info_rsa_sha1_signature() {
        let key =
            openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
        let mut name = openssl::x509::X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "sha1.example.test")
            .unwrap();
        let name = name.build();
        let mut builder = openssl::x509::X509::builder().unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(openssl::asn1::Asn1Time::days_from_now(0).unwrap().as_ref())
            .unwrap();
        builder
            .set_not_after(openssl::asn1::Asn1Time::days_from_now(1).unwrap().as_ref())
            .unwrap();
        builder
            .sign(&key, openssl::hash::MessageDigest::sha1())
            .unwrap();
        let cert_der = rustls_pki_types::CertificateDer::from(builder.build().to_der().unwrap());

        assert_eq!(
            ClientSimulator::extract_certificate_info(&cert_der).as_deref(),
            Some("RSA 2048 (SHA1)")
        );
    }

    #[test]
    fn test_extract_certificate_info_ecdsa_p521_sha512() {
        let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::SECP521R1).unwrap();
        let key = openssl::pkey::PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap())
            .unwrap();
        let mut name = openssl::x509::X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "p521.example.test")
            .unwrap();
        let name = name.build();

        let mut builder = openssl::x509::X509::builder().unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(openssl::asn1::Asn1Time::days_from_now(0).unwrap().as_ref())
            .unwrap();
        builder
            .set_not_after(openssl::asn1::Asn1Time::days_from_now(1).unwrap().as_ref())
            .unwrap();
        builder
            .sign(&key, openssl::hash::MessageDigest::sha512())
            .unwrap();
        let cert_der = rustls_pki_types::CertificateDer::from(builder.build().to_der().unwrap());

        assert_eq!(
            ClientSimulator::extract_certificate_info(&cert_der).as_deref(),
            Some("ECDSA P-521 (SHA512)")
        );
    }

    #[test]
    fn test_extract_certificate_info_ecdsa_curves_and_unknown_key() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let cert_der = rustls_pki_types::CertificateDer::from(cert.der().as_ref().to_vec());

        assert_eq!(
            ClientSimulator::extract_certificate_info(&cert_der).as_deref(),
            Some("ECDSA P-384 (SHA384)")
        );

        let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::SECP224R1).unwrap();
        let key = openssl::pkey::PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap())
            .unwrap();
        let mut name = openssl::x509::X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "unknown-curve.example.test")
            .unwrap();
        let name = name.build();
        let mut builder = openssl::x509::X509::builder().unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(openssl::asn1::Asn1Time::days_from_now(0).unwrap().as_ref())
            .unwrap();
        builder
            .set_not_after(openssl::asn1::Asn1Time::days_from_now(1).unwrap().as_ref())
            .unwrap();
        builder
            .sign(&key, openssl::hash::MessageDigest::sha256())
            .unwrap();
        let cert_der = rustls_pki_types::CertificateDer::from(builder.build().to_der().unwrap());
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(std::io::sink)
            .finish();

        assert_eq!(
            crate::test_tracing::with_subscriber(subscriber, || {
                ClientSimulator::extract_certificate_info(&cert_der)
            })
            .as_deref(),
            Some("ECDSA unknown curve (SHA256)")
        );

        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let cert_der = rustls_pki_types::CertificateDer::from(cert.der().as_ref().to_vec());

        // Regression: EdDSA and ECDSA-SHA1 certificates were "Unknown (Unknown)"
        // or "(Unknown)".
        assert_eq!(
            ClientSimulator::extract_certificate_info(&cert_der).as_deref(),
            Some("Ed25519 (Ed25519)")
        );

        let self_signed = |key: &openssl::pkey::PKey<openssl::pkey::Private>,
                           digest: openssl::hash::MessageDigest| {
            let mut name = openssl::x509::X509NameBuilder::new().unwrap();
            name.append_entry_by_text("CN", "key.example.test").unwrap();
            let name = name.build();
            let mut builder = openssl::x509::X509::builder().unwrap();
            builder.set_subject_name(&name).unwrap();
            builder.set_issuer_name(&name).unwrap();
            builder.set_pubkey(key).unwrap();
            builder
                .set_not_before(openssl::asn1::Asn1Time::days_from_now(0).unwrap().as_ref())
                .unwrap();
            builder
                .set_not_after(openssl::asn1::Asn1Time::days_from_now(1).unwrap().as_ref())
                .unwrap();
            builder.sign(key, digest).unwrap();
            rustls_pki_types::CertificateDer::from(builder.build().to_der().unwrap())
        };
        let ed448 = openssl::pkey::PKey::generate_ed448().unwrap();
        assert_eq!(
            ClientSimulator::extract_certificate_info(&self_signed(
                &ed448,
                openssl::hash::MessageDigest::null()
            ))
            .as_deref(),
            Some("Ed448 (Ed448)")
        );
        let p256 =
            openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap();
        let ecdsa =
            openssl::pkey::PKey::from_ec_key(openssl::ec::EcKey::generate(&p256).unwrap()).unwrap();
        assert_eq!(
            ClientSimulator::extract_certificate_info(&self_signed(
                &ecdsa,
                openssl::hash::MessageDigest::sha1()
            ))
            .as_deref(),
            Some("ECDSA P-256 (SHA1)")
        );
        let dsa =
            openssl::pkey::PKey::from_dsa(openssl::dsa::Dsa::generate(2048).unwrap()).unwrap();
        assert_eq!(
            ClientSimulator::extract_certificate_info(&self_signed(
                &dsa,
                openssl::hash::MessageDigest::sha256()
            ))
            .as_deref(),
            Some("Unknown (Unknown)")
        );
    }

    #[test]
    fn test_extract_certificate_info_invalid_der() {
        let cert_der = rustls_pki_types::CertificateDer::from(Vec::new());
        assert!(ClientSimulator::extract_certificate_info(&cert_der).is_none());
    }

    #[test]
    fn test_build_client_config_success() {
        let _ = crate::utils::rustls_provider::install_default();
        let simulator = sample_simulator();
        let profile = sample_profile(Some("tls1_3"));
        let config = simulator.build_client_config(&profile).unwrap();
        assert!(config.enable_sni);
    }

    #[test]
    fn test_build_client_config_defaults_when_protocol_is_unspecified() {
        let _ = crate::utils::rustls_provider::install_default();
        let config = sample_simulator()
            .build_client_config(&sample_profile(None))
            .unwrap();

        assert!(config.enable_sni);
    }

    #[test]
    fn test_build_client_config_accepts_hex_protocol_versions() {
        let _ = crate::utils::rustls_provider::install_default();
        let simulator = sample_simulator();
        let profile = sample_profile(Some("0x0304"));

        let config = simulator.build_client_config(&profile).unwrap();

        assert!(config.enable_sni);
    }

    #[test]
    fn test_parse_highest_protocol_accepts_defaults_and_all_hex_versions() {
        assert_eq!(ClientSimulator::parse_highest_protocol(None).unwrap(), None);
        assert_eq!(
            ClientSimulator::parse_highest_protocol(Some("  ")).unwrap(),
            None
        );

        for (value, protocol) in [
            ("0x0002", Protocol::SSLv2),
            ("0x0300", Protocol::SSLv3),
            ("0x0301", Protocol::TLS10),
            ("0x0302", Protocol::TLS11),
            ("0x0303", Protocol::TLS12),
            ("0x0304", Protocol::TLS13),
        ] {
            assert_eq!(
                ClientSimulator::parse_highest_protocol(Some(value)).unwrap(),
                Some(protocol)
            );
        }

        assert!(ClientSimulator::parse_highest_protocol(Some("0xzzzz")).is_err());
        assert!(ClientSimulator::parse_highest_protocol(Some("0x1234")).is_err());
        assert!(ClientSimulator::parse_highest_protocol(Some("tls-unknown")).is_err());
    }

    #[test]
    fn test_build_client_config_rejects_quic_profiles() {
        let simulator = sample_simulator();
        let profile = sample_profile(Some("quic"));

        let err = simulator
            .build_client_config(&profile)
            .expect_err("QUIC profiles cannot use the TLS simulation handshake");

        assert!(err.to_string().contains("QUIC"));
    }

    #[test]
    fn test_build_client_config_honors_profile_sni_setting() {
        let _ = crate::utils::rustls_provider::install_default();
        let simulator = sample_simulator();
        let mut profile = sample_profile(Some("tls1_3"));
        profile.uses_sni = false;

        let config = simulator.build_client_config(&profile).unwrap();

        assert!(!config.enable_sni);
    }

    #[test]
    fn test_build_client_config_rejects_rustls_unsupported_tls10() {
        let simulator = sample_simulator();
        let profile = sample_profile(Some("0x0301"));

        let err = simulator
            .build_client_config(&profile)
            .expect_err("TLS 1.0 profile should not be simulated as TLS 1.2");

        assert!(err.to_string().contains("not supported by rustls"));
    }

    #[tokio::test]
    async fn test_simulate_client_completes_local_tls_handshake() {
        let _ = crate::utils::rustls_provider::install_default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let port = listener.local_addr().expect("listener address").port();
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("test certificate should generate");
        let server_config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![generated.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(
                        generated.signing_key.serialize_der(),
                    ),
                ),
            )
            .expect("test server config should build");
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_config));
        let server = tokio::spawn(async move {
            let (stream, _) = listener
                .accept()
                .await
                .expect("simulated client should connect");
            acceptor
                .accept(stream)
                .await
                .expect("simulated TLS handshake should complete");
        });

        let target = Target::with_ips(
            "localhost".to_string(),
            port,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .expect("loopback target should be valid");
        let result = ClientSimulator::new(target)
            .simulate_client(&sample_profile(Some("tls1_3")))
            .await;
        server.await.expect("test TLS server should complete");

        assert!(result.success, "simulation failed: {:?}", result.error);
        assert_eq!(result.protocol, Some(Protocol::TLS13));
        assert!(
            result
                .cipher
                .as_deref()
                .is_some_and(|cipher| cipher.starts_with("TLS_AES_"))
        );
        assert!(result.forward_secrecy);
        assert!(result.handshake_time_ms.is_some());
        assert!(result.certificate_type.is_some());
    }

    #[tokio::test]
    async fn post_quantum_profile_negotiates_x25519mlkem768() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let port = listener.local_addr().expect("listener address").port();
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("test certificate should generate");
        let server_config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the default versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![generated.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                generated.signing_key.serialize_der(),
            )),
        )
        .expect("test server config should build");
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_config));
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("client should connect");
            acceptor
                .accept(stream)
                .await
                .expect("simulated TLS handshake should complete");
        });
        let target = Target::with_ips(
            "localhost".to_string(),
            port,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .expect("loopback target should be valid");
        let mut profile = sample_profile(Some("tls1_3"));
        profile.curves = vec!["X25519MLKEM768".to_string(), "x25519".to_string()];

        let result = ClientSimulator::new(target).simulate_client(&profile).await;
        server.await.expect("test TLS server should complete");

        assert!(result.success, "simulation failed: {:?}", result.error);
        assert_eq!(result.key_exchange.as_deref(), Some("ECDH X25519MLKEM768"));
    }

    /// OpenSSL TLS 1.3 server holding only an Ed25519 certificate, answering
    /// `connections` handshakes.
    fn spawn_ed25519_tls13_server(connections: usize) -> std::net::SocketAddr {
        use openssl::asn1::Asn1Time;
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;
        use openssl::ssl::{SslAcceptor, SslMethod};
        use openssl::x509::{X509Builder, X509NameBuilder};

        let key = PKey::generate_ed25519().expect("Ed25519 key");
        let mut name = X509NameBuilder::new().expect("name builder");
        name.append_entry_by_text("CN", "localhost").expect("CN");
        let name = name.build();
        let mut cert = X509Builder::new().expect("x509 builder");
        cert.set_version(2).expect("version");
        cert.set_subject_name(&name).expect("subject");
        cert.set_issuer_name(&name).expect("issuer");
        cert.set_pubkey(&key).expect("public key");
        cert.set_not_before(&Asn1Time::days_from_now(0).expect("not before"))
            .expect("set not before");
        cert.set_not_after(&Asn1Time::days_from_now(1).expect("not after"))
            .expect("set not after");
        cert.sign(&key, MessageDigest::null()).expect("sign");
        let mut acceptor = SslAcceptor::mozilla_modern_v5(SslMethod::tls()).expect("acceptor");
        acceptor.set_private_key(&key).expect("private key");
        acceptor
            .set_certificate(&cert.build())
            .expect("certificate");
        let acceptor = acceptor.build();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let addr = listener.local_addr().expect("listener address");
        std::thread::spawn(move || {
            for stream in listener.incoming().take(connections).flatten() {
                // Clients without Ed25519 are refused; that is the point.
                let _ = acceptor.accept(stream);
            }
        });
        addr
    }

    #[tokio::test]
    async fn browsers_fail_against_a_certificate_key_they_cannot_verify() {
        // Regression: the simulated browsers offered Ed25519, which no browser
        // does, and were reported as connecting to an Ed25519-only server.
        let addr = spawn_ed25519_tls13_server(4);
        let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
            .expect("loopback target should be valid");
        let simulator = ClientSimulator::new(target);
        let db = client_db().expect("client database");

        let chrome = db
            .get_by_id("chromium_137_win11")
            .expect("Chromium profile");
        let result = simulator.simulate_client(chrome).await;
        assert!(!result.success, "{result:?}");
        assert!(!result.inconclusive, "{result:?}");

        // A client that offers Ed25519 still connects.
        let mut ed25519_client = sample_profile(Some("tls1_3"));
        ed25519_client.handshake_bytes = Some(
            "16030100370100003303030000000000000000000000000000000000000000000000000000000000000000000002130101000008000d000400020807"
                .to_string(),
        );
        let result = simulator.simulate_client(&ed25519_client).await;
        assert!(result.success, "{result:?}");
    }

    #[tokio::test]
    async fn failure_after_the_server_hello_is_not_replayed_into_a_success() {
        // Regression: a rustls server picks the signature scheme after its
        // ServerHello, so it refuses a browser (no Ed25519) only then. The
        // simulator replayed the captured ClientHello, which stops at a TLS
        // 1.3 ServerHello, and reported the refused browser as connecting.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let port = listener.local_addr().expect("listener address").port();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).expect("Ed25519 key");
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .expect("certificate params")
            .self_signed(&key)
            .expect("Ed25519 certificate");
        let server_config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the default versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                key.serialize_der(),
            )),
        )
        .expect("test server config should build");
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_config));
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("client should connect");
            assert!(acceptor.accept(stream).await.is_err());
        });
        let target = Target::with_ips(
            "localhost".to_string(),
            port,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .expect("loopback target should be valid");
        let db = client_db().expect("client database");
        let chrome = db
            .get_by_id("chromium_137_win11")
            .expect("Chromium profile");

        let result = ClientSimulator::new(target).simulate_client(chrome).await;
        server.await.expect("test TLS server should complete");

        assert!(!result.success, "{result:?}");
        assert!(!result.inconclusive, "{result:?}");
        assert!(
            result
                .error
                .is_some_and(|error| error.contains("HandshakeFailure"))
        );
    }

    /// Loopback server that answers the ClientHello with `reply` and closes.
    async fn rejecting_server(reply: &'static [u8]) -> (Target, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let port = listener.local_addr().expect("listener address").port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("client connects");
            crate::utils::test_support::read_tls_record(&mut stream).await;
            stream.write_all(reply).await.expect("reply written");
            crate::utils::test_support::finish_reply(&mut stream).await;
        });
        let target = Target::with_ips(
            "localhost".to_string(),
            port,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .expect("loopback target");
        (target, server)
    }

    const HANDSHAKE_FAILURE_ALERT: &[u8] = &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
    const PROTOCOL_VERSION_ALERT: &[u8] = &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46];

    fn cbc_capable_profile() -> ClientProfile {
        let mut profile = sample_profile(Some("tls1_2"));
        profile.cipher_string =
            Some("ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA".to_string());
        profile
    }

    #[tokio::test]
    async fn rejection_is_inconclusive_when_profile_offers_unemulated_suites() {
        // Regression: a CBC-only TLS 1.2 server that real browsers reach was
        // reported as "0/5 clients" because rustls cannot offer CBC suites.
        let (target, server) = rejecting_server(HANDSHAKE_FAILURE_ALERT).await;
        let result = ClientSimulator::new(target)
            .simulate_client(&cbc_capable_profile())
            .await;
        server.await.expect("fixture finishes");

        assert!(!result.success);
        assert!(result.inconclusive);
        let error = result.error.expect("inconclusive results explain why");
        assert!(error.contains("ECDHE-RSA-AES128-SHA"), "{error}");
    }

    #[tokio::test]
    async fn rejection_is_a_failure_when_everything_was_offered() {
        let (target, server) = rejecting_server(HANDSHAKE_FAILURE_ALERT).await;
        let result = ClientSimulator::new(target)
            .simulate_client(&sample_profile(Some("tls1_2")))
            .await;
        server.await.expect("fixture finishes");

        assert!(!result.success);
        assert!(!result.inconclusive);
    }

    #[tokio::test]
    async fn version_rejection_and_eof_are_classified() {
        let (target, server) = rejecting_server(PROTOCOL_VERSION_ALERT).await;
        let result = ClientSimulator::new(target)
            .simulate_client(&cbc_capable_profile())
            .await;
        server.await.expect("fixture finishes");
        assert!(!result.inconclusive, "a version mismatch is a real failure");

        let (target, server) = rejecting_server(b"").await;
        let result = ClientSimulator::new(target)
            .simulate_client(&cbc_capable_profile())
            .await;
        server.await.expect("fixture finishes");
        assert!(
            result.inconclusive,
            "closing on the ClientHello is a rejection"
        );
    }

    #[test]
    fn server_rejection_classification_covers_error_shapes() {
        let wrap =
            |error: rustls::Error| std::io::Error::new(std::io::ErrorKind::InvalidData, error);
        assert!(ClientSimulator::is_server_rejection(&wrap(
            rustls::Error::AlertReceived(rustls::AlertDescription::InsufficientSecurity)
        )));
        assert!(!ClientSimulator::is_server_rejection(&wrap(
            rustls::Error::DecryptError
        )));
        assert!(ClientSimulator::is_server_rejection(&std::io::Error::from(
            std::io::ErrorKind::ConnectionReset
        )));
        assert!(!ClientSimulator::is_server_rejection(
            &std::io::Error::from(std::io::ErrorKind::TimedOut)
        ));
        let profile = cbc_capable_profile();
        assert!(
            ClientSimulator::unemulated_rejection(&profile, &crate::TlsError::NoSocketAddresses)
                .is_none()
        );
    }

    #[tokio::test]
    async fn simulate_client_reports_missing_socket_addresses() {
        let target = Target {
            hostname: "localhost".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        };

        let result = ClientSimulator::new(target)
            .simulate_client(&sample_profile(Some("tls1_3")))
            .await;

        assert!(!result.success);
        assert!(
            result
                .error
                .as_deref()
                .is_some_and(|error| { error.contains("No socket addresses") })
        );
    }

    #[tokio::test]
    async fn simulate_client_reports_invalid_server_name_after_connecting() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let port = listener.local_addr().expect("listener address").port();
        let server = tokio::spawn(async move {
            let (_stream, _) = listener
                .accept()
                .await
                .expect("simulated client should connect before hostname validation");
        });
        let target = Target {
            hostname: "invalid..host".to_string(),
            port,
            ip_addresses: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        };

        let result = ClientSimulator::new(target)
            .simulate_client(&sample_profile(Some("tls1_3")))
            .await;

        server.await.expect("loopback fixture should finish");
        assert!(!result.success);
        assert!(result.error.as_deref().is_some_and(|error| {
            error.contains("Invalid DNS name") || error.contains("Invalid server name")
        }));
    }

    #[tokio::test]
    async fn simulate_client_reports_tls_handshake_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let port = listener.local_addr().expect("listener address").port();
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (stream, _) = listener
                .accept()
                .await
                .expect("simulated client should connect");
            let _ = accepted_tx.send(());
            let _stream = stream;
            std::future::pending::<()>().await;
        });
        let target = Target::with_ips(
            "localhost".to_string(),
            port,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .expect("loopback target should be valid");
        let mut simulator = ClientSimulator::new(target);
        simulator.read_timeout = Duration::from_millis(10);

        let result = simulator
            .simulate_client(&sample_profile(Some("tls1_3")))
            .await;

        accepted_rx
            .await
            .expect("the local peer should accept the handshake connection");
        server.abort();
        assert!(!result.success);
        assert!(
            result
                .error
                .as_deref()
                .is_some_and(|error| { error.to_lowercase().contains("timed out") })
        );
    }

    /// testssl.sh maps `--starttls` to a client-simulation service and
    /// simulates the profiles of that service or of `ANY` service.
    #[test]
    fn starttls_scans_simulate_the_clients_of_their_service() {
        use crate::starttls::StarttlsProtocol as P;
        for (protocol, service) in [
            (P::SMTP, "SMTP"),
            (P::SMTPS, "SMTP"),
            (P::LMTP, "SMTP"),
            (P::POP3, "POP"),
            (P::POP3S, "POP"),
            (P::IMAP, "IMAP"),
            (P::IMAPS, "IMAP"),
            (P::FTP, "FTP"),
            (P::FTPS, "FTP"),
            (P::POSTGRES, "ANY"),
            (P::XMPP, "ANY"),
        ] {
            assert_eq!(simulation_service(Some(protocol), false), Some(service));
        }
        assert_eq!(simulation_service(None, true), Some("SMTP"));
        assert_eq!(simulation_service(None, false), None);

        let db = client_db().unwrap();
        let names = |service: &str| -> Vec<&str> {
            db.current_clients()
                .into_iter()
                .filter(|client| serves(client, service))
                .map(|client| client.short_id.as_str())
                .collect()
        };
        let smtp = names("SMTP");
        assert!(smtp.contains(&"thunderbird_91_9"), "{smtp:?}");
        assert!(smtp.contains(&"openssl_350"), "{smtp:?}");
        assert!(
            !smtp.iter().any(|id| id.starts_with("chromium")),
            "{smtp:?}"
        );
        let any = names("ANY");
        assert!(!any.contains(&"thunderbird_91_9"), "{any:?}");
        assert!(any.contains(&"java_2106"), "{any:?}");
        // FTP clients include the browsers that list FTP.
        assert!(names("FTP").contains(&"ie_11_win10"));
    }

    #[tokio::test]
    async fn starttls_client_simulation_uses_the_service_profiles() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let target = Target::with_ips(
            "localhost".to_string(),
            port,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .unwrap();
        let db = client_db().unwrap();
        let expected: Vec<String> = db
            .current_clients()
            .into_iter()
            .filter(|client| serves(client, "SMTP"))
            .map(|client| client.name.clone())
            .collect();
        for simulator in [
            ClientSimulator::new(target.clone())
                .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP), None),
            ClientSimulator::new(target.clone()).with_non_http_service(true),
        ] {
            let results = simulator.simulate_popular_clients().await.unwrap();
            let names: Vec<String> = results.iter().map(|r| r.client_name.clone()).collect();
            assert_eq!(names, expected);
            assert!(results.iter().all(|result| !result.success));
        }
    }

    #[tokio::test]
    async fn all_and_popular_client_simulations_report_local_handshake_failures() {
        let db = client_db().expect("embedded client database should load");
        let all_clients = db.current_clients().len();
        let popular_clients = POPULAR_CLIENT_FAMILIES
            .iter()
            .filter(|family| db.latest_by_family(family).is_some())
            .count();
        assert!(all_clients > 0);
        assert!(popular_clients > 0);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let port = listener.local_addr().expect("listener address").port();
        let server = tokio::spawn(async move {
            for _ in 0..all_clients + popular_clients {
                let (stream, _) = listener
                    .accept()
                    .await
                    .expect("simulated client should connect to loopback");
                drop(stream);
            }
        });
        let target = Target::with_ips(
            "localhost".to_string(),
            port,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .expect("loopback target should be valid");
        let simulator = ClientSimulator::new(target);

        let all_results = simulator
            .simulate_all_clients()
            .await
            .expect("all embedded profiles should be simulated");
        assert_eq!(all_results.len(), all_clients);
        assert!(all_results.iter().all(|result| !result.success));

        let popular_results = simulator
            .simulate_popular_clients()
            .await
            .expect("popular embedded profiles should be simulated");
        assert_eq!(popular_results.len(), popular_clients);
        assert!(popular_results.iter().all(|result| !result.success));

        server
            .await
            .expect("loopback fixture should accept all clients");
    }

    #[tokio::test]
    async fn starttls_negotiation_failure_is_returned_in_simulation_result() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let port = listener.local_addr().expect("listener address").port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener
                .accept()
                .await
                .expect("simulated client should connect");
            stream
                .write_all(b"500 SMTP unavailable\r\n")
                .await
                .expect("fixture should send its rejection");
        });
        let target = Target::with_ips(
            "localhost".to_string(),
            port,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .expect("loopback target should be valid");
        let result = ClientSimulator::new(target)
            .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP), None)
            .simulate_client(&sample_profile(Some("tls1_3")))
            .await;

        server.await.expect("loopback fixture should finish");
        assert!(!result.success);
        assert!(result.error.as_deref().is_some_and(|error| {
            error.contains("STARTTLS negotiation failed before client simulation")
        }));
    }
}
