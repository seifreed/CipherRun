// ALPN (Application-Layer Protocol Negotiation) Detection
// RFC 7301 - TLS Application-Layer Protocol Negotiation Extension

use crate::Result;
use crate::utils::network::Target;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::time::{Duration, timeout};

/// ALPN detection result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlpnResult {
    pub supported_protocols: Vec<String>,
    pub http2_supported: bool,
    pub http3_supported: bool,
    /// The HTTP/3 request over QUIC did not complete (no QUIC listener, UDP
    /// filtered, failed QUIC handshake), so HTTP/3 support is unknown and
    /// `http3_supported` is false without meaning "not supported".
    #[serde(default)]
    pub http3_inconclusive: bool,
    pub negotiated_protocol: Option<String>,
    pub details: Vec<String>,
    #[serde(default)]
    pub inconclusive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AlpnProbeOutcome {
    Negotiated(String),
    NotNegotiated,
    Inconclusive,
}

#[cfg_attr(coverage_nightly, inline(never))]
fn http3_error_category(error: &reqwest::Error) -> &'static str {
    if error.is_timeout() {
        "timeout"
    } else if error.is_connect() {
        "connect"
    } else {
        "request"
    }
}

/// ALPN protocol tester
pub struct AlpnTester {
    target: Target,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_hostname: Option<String>,
    /// SNI override (`--sni-name`); `None` derives it from the target hostname.
    sni_hostname: Option<String>,
    starttls_server_mode: bool,
    /// The scanned service is not HTTP (`--mx` on implicit-TLS port 465);
    /// STARTTLS services are never HTTP either.
    non_http_service: bool,
    /// Rechecks the target when probes go unanswered, so a target that went
    /// silent ends the probes instead of each timing out.
    liveness: crate::utils::target_liveness::TargetLiveness,
}

impl AlpnTester {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            starttls: None,
            starttls_hostname: None,
            sni_hostname: None,
            starttls_server_mode: false,
            non_http_service: false,
            liveness: crate::utils::target_liveness::TargetLiveness::new("alpn", None),
        }
    }

    /// Why the recheck found the target gone during the probes, taken once.
    pub(crate) fn take_lost_target(&self) -> Option<crate::TlsError> {
        self.liveness.take_lost()
    }

    /// Recheck the target with `check` once probes go unanswered: a target
    /// found gone gets no further probe (they stay inconclusive), and
    /// [`Self::take_lost_target`] says why.
    pub(crate) fn with_liveness_check(
        mut self,
        check: crate::utils::target_liveness::LivenessCheck,
    ) -> Self {
        self.liveness = crate::utils::target_liveness::TargetLiveness::new("alpn", Some(check));
        self
    }

    /// Mark the service as not HTTP, so no HTTP/2 or SPDY advice is given.
    pub fn with_non_http_service(mut self, non_http_service: bool) -> Self {
        self.non_http_service = non_http_service;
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

    /// Send `sni` (from `--sni-name`) instead of the target hostname as SNI,
    /// and use it as the HTTP/3 request authority.
    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni_hostname = sni;
        self
    }

    /// Name presented to the server: the SNI override, else the target host.
    /// An IP literal yields an IP `ServerName`, for which no SNI is sent.
    fn server_name_host(&self) -> &str {
        self.sni_hostname
            .as_deref()
            .unwrap_or(&self.target.hostname)
    }

    /// Host used in the HTTP/3 request URL, which sets both the QUIC SNI and
    /// the `:authority` pseudo-header. IPv6 literals are bracketed.
    fn http3_host(&self) -> String {
        crate::utils::network::display_target_host(self.server_name_host())
    }

    pub fn with_starttls_server_mode(mut self, server_mode: bool) -> Self {
        self.starttls_server_mode = server_mode;
        self
    }

    fn probe_addr(&self) -> Result<std::net::SocketAddr> {
        crate::utils::target_addrs::first_socket_addr(&self.target)
    }

    /// Test ALPN support with various protocols
    pub async fn test_alpn(&self) -> Result<AlpnResult> {
        // List of common protocols tested over TLS/TCP. HTTP/3 is probed
        // separately with a real QUIC request below.
        let _protocols_to_test = [
            vec![b"h2".to_vec()],                       // HTTP/2
            vec![b"http/1.1".to_vec()],                 // HTTP/1.1
            vec![b"h2".to_vec(), b"http/1.1".to_vec()], // HTTP/2 with fallback
        ];

        // Test HTTP/2 first
        let http2 = self.test_protocol(vec![b"h2".to_vec()]).await?;
        // Test HTTP/1.1
        let http11 = self.test_protocol(vec![b"http/1.1".to_vec()]).await?;
        let http3 = self.test_http3().await?;
        // Test with both protocols to see preference
        let preferred = self
            .test_protocol(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
            .await?;

        Ok(Self::result_from_probe_outcomes(
            http2, http11, http3, preferred,
        ))
    }

    fn result_from_probe_outcomes(
        http2: AlpnProbeOutcome,
        http11: AlpnProbeOutcome,
        http3: AlpnProbeOutcome,
        preferred: AlpnProbeOutcome,
    ) -> AlpnResult {
        let mut result = AlpnResult {
            supported_protocols: Vec::new(),
            http2_supported: false,
            http3_supported: false,
            http3_inconclusive: false,
            negotiated_protocol: None,
            details: Vec::new(),
            inconclusive: false,
        };
        let mut saw_inconclusive_probe = false;

        match http2 {
            AlpnProbeOutcome::Negotiated(proto) if proto == "h2" => {
                result.http2_supported = true;
                result.supported_protocols.push("h2".to_string());
                result
                    .details
                    .push("✓ HTTP/2 (h2) is supported".to_string());
            }
            AlpnProbeOutcome::Inconclusive => saw_inconclusive_probe = true,
            AlpnProbeOutcome::Negotiated(_) | AlpnProbeOutcome::NotNegotiated => {}
        }

        match http11 {
            AlpnProbeOutcome::Negotiated(proto) if proto == "http/1.1" => {
                result.supported_protocols.push("http/1.1".to_string());
                result.details.push("✓ HTTP/1.1 is supported".to_string());
            }
            AlpnProbeOutcome::Inconclusive => saw_inconclusive_probe = true,
            AlpnProbeOutcome::Negotiated(_) | AlpnProbeOutcome::NotNegotiated => {}
        }

        match http3 {
            AlpnProbeOutcome::Negotiated(protocol) if protocol == "h3" => {
                result.http3_supported = true;
                result.supported_protocols.push(protocol);
                result
                    .details
                    .push("✓ HTTP/3 (h3) completed a QUIC request".to_string());
            }
            // Most servers have no QUIC listener, so the HTTP/3 request
            // fails; that leaves HTTP/3 unknown but says nothing about the
            // TLS ALPN extension, which the TCP probes answer on their own.
            AlpnProbeOutcome::Inconclusive => {
                result.http3_inconclusive = true;
                result
                    .details
                    .push("HTTP/3 probe inconclusive - QUIC request did not complete".to_string());
            }
            AlpnProbeOutcome::Negotiated(_) | AlpnProbeOutcome::NotNegotiated => {
                result
                    .details
                    .push("HTTP/3 (h3) was not negotiated".to_string());
            }
        }

        match preferred {
            AlpnProbeOutcome::Negotiated(proto) => {
                result.negotiated_protocol = Some(proto.clone());
                result.details.push(format!("Server prefers: {}", proto));
            }
            AlpnProbeOutcome::Inconclusive => saw_inconclusive_probe = true,
            AlpnProbeOutcome::NotNegotiated => {}
        }

        result.inconclusive = result.supported_protocols.is_empty() && saw_inconclusive_probe;

        if result.inconclusive {
            result.details.push(
                "ALPN support inconclusive - no complete TLS ALPN probe succeeded".to_string(),
            );
        } else if result.supported_protocols.is_empty() {
            result
                .details
                .push("No ALPN protocols supported or ALPN not enabled".to_string());
        }

        result
    }

    /// Probe HTTP/3 with a real QUIC request. Unlike a TCP ALPN probe, this
    /// validates the UDP transport and HTTP/3 application handshake.
    #[cfg_attr(coverage_nightly, inline(never))]
    async fn test_http3(&self) -> Result<AlpnProbeOutcome> {
        if self.starttls.is_some() {
            return Ok(AlpnProbeOutcome::NotNegotiated);
        }
        if self.liveness.is_lost() {
            return Ok(AlpnProbeOutcome::Inconclusive);
        }

        let started = std::time::Instant::now();
        let addr = self.probe_addr()?;
        let host = self.http3_host();
        let url = format!("https://{}:{}/", host, self.target.port);
        let client = build_http3_client(self.server_name_host(), addr)?;

        match client
            .get(&url)
            .version(reqwest::Version::HTTP_3)
            .send()
            .await
        {
            Ok(_) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "http3.request.completed", outcome = "negotiated", protocol = "h3", duration_ms = started.elapsed().as_millis() as u64, "HTTP/3 request completed");
                Ok(AlpnProbeOutcome::Negotiated("h3".to_string()))
            }
            Err(error) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "http3.request.inconclusive", outcome = "inconclusive", error_category = http3_error_category(&error), duration_ms = started.elapsed().as_millis() as u64, "HTTP/3 request did not complete");
                Ok(AlpnProbeOutcome::Inconclusive)
            }
        }
    }

    /// Test a specific ALPN protocol
    #[cfg_attr(coverage_nightly, inline(never))]
    async fn test_protocol(&self, protocols: Vec<Vec<u8>>) -> Result<AlpnProbeOutcome> {
        // A target found gone gets no further probe.
        if self.liveness.is_lost() {
            return Ok(AlpnProbeOutcome::Inconclusive);
        }
        let started = std::time::Instant::now();
        let addr = self.probe_addr()?;
        let config = crate::utils::insecure_tls::insecure_post_quantum_client_config()?;
        let outcome = self.test_protocol_on_addr(addr, &protocols, config).await;
        let duration_ms = started.elapsed().as_millis() as u64;
        match &outcome {
            AlpnProbeOutcome::Negotiated(proto_str) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "alpn.probe.completed", requested_protocols = ?protocols, negotiated_protocol = %proto_str, outcome = "negotiated", duration_ms, "ALPN probe completed");
            }
            AlpnProbeOutcome::NotNegotiated => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "alpn.probe.completed", requested_protocols = ?protocols, outcome = "not_negotiated", duration_ms, "ALPN probe completed");
            }
            AlpnProbeOutcome::Inconclusive => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "alpn.probe.inconclusive", requested_protocols = ?protocols, duration_ms, "ALPN probe could not complete");
            }
        }
        self.liveness
            .finished("alpn_probe", outcome == AlpnProbeOutcome::Inconclusive)
            .await;
        Ok(outcome)
    }

    /// Opens the probe connection, upgrading via STARTTLS first when set.
    async fn connect_probe(&self, addr: std::net::SocketAddr) -> Result<tokio::net::TcpStream> {
        if let Some(starttls) = self.starttls {
            let hostname = self
                .starttls_hostname
                .clone()
                .unwrap_or_else(|| self.target.hostname.clone());
            crate::utils::network::connect_with_starttls(
                addr,
                Duration::from_secs(5),
                Some(starttls),
                &hostname,
                self.starttls_server_mode,
            )
            .await
        } else {
            crate::utils::network::connect_with_timeout(addr, Duration::from_secs(5), None).await
        }
    }

    async fn test_protocol_on_addr(
        &self,
        addr: std::net::SocketAddr,
        protocols: &[Vec<u8>],
        config: rustls::ClientConfig,
    ) -> AlpnProbeOutcome {
        let stream = match self.connect_probe(addr).await {
            Ok(s) => s,
            Err(error) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "alpn.probe.connect_failed", error_code = error.observability_code(), "ALPN probe could not connect");
                return AlpnProbeOutcome::Inconclusive;
            }
        };

        // ALPN negotiation is independent of certificate validity, so use the
        // non-verifying connector (certificate trust is assessed separately).
        // A verifying config would make ALPN undetectable (inconclusive) on
        // self-signed/expired/untrusted hosts. The caller's config offers the
        // ML-KEM groups after the classical ones, so a post-quantum-only
        // server (X25519MLKEM768 alone) still handshakes.
        let mut config = config;
        config.alpn_protocols = protocols.to_vec();

        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));

        let server_name =
            match crate::utils::network::server_name_for_hostname(self.server_name_host()) {
                Ok(name) => name,
                Err(_) => return AlpnProbeOutcome::Inconclusive,
            };

        // Attempt TLS handshake with ALPN
        match timeout(
            Duration::from_secs(10),
            connector.connect(server_name, stream),
        )
        .await
        {
            Ok(Ok(tls_stream)) => {
                // Check which protocol was negotiated
                let (_, connection) = tls_stream.get_ref();
                match connection.alpn_protocol() {
                    Some(protocol) => {
                        AlpnProbeOutcome::Negotiated(String::from_utf8_lossy(protocol).to_string())
                    }
                    None => AlpnProbeOutcome::NotNegotiated,
                }
            }
            // RFC 7301 section 3.2: a server that supports none of the
            // offered protocols answers with a no_application_protocol
            // alert (nginx, rustls). That is a definitive "not supported",
            // not an incomplete probe.
            Ok(Err(error)) if server_rejected_alpn(&error) => AlpnProbeOutcome::NotNegotiated,
            // rustls offers only TLS 1.2+ AEAD suites; a server limited to
            // TLS 1.0/1.1, CBC or DHE suites still negotiates ALPN, so ask
            // again with OpenSSL accepting legacy servers.
            _ => self.test_protocol_legacy(addr, protocols).await,
        }
    }

    /// ALPN probe through OpenSSL at security level 0, for servers rustls
    /// cannot handshake with.
    async fn test_protocol_legacy(
        &self,
        addr: std::net::SocketAddr,
        protocols: &[Vec<u8>],
    ) -> AlpnProbeOutcome {
        match self.negotiate_legacy(addr, protocols).await {
            Ok(Some(protocol)) => AlpnProbeOutcome::Negotiated(protocol),
            Ok(None) => AlpnProbeOutcome::NotNegotiated,
            Err(error) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "alpn.probe.legacy_failed", error_code = error.observability_code(), "ALPN probe through OpenSSL could not complete");
                AlpnProbeOutcome::Inconclusive
            }
        }
    }

    async fn negotiate_legacy(
        &self,
        addr: std::net::SocketAddr,
        protocols: &[Vec<u8>],
    ) -> Result<Option<String>> {
        let stream = self.connect_probe(addr).await?;
        let std_stream = crate::utils::network::into_blocking_std_stream(
            stream,
            crate::constants::TLS_HANDSHAKE_TIMEOUT,
        )?;
        let (hostname, use_sni) = crate::utils::network::openssl_hostname_and_sni(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );
        let wire = alpn_wire_format(protocols);
        crate::utils::task::await_blocking_task(
            crate::utils::task::spawn_blocking_with_current_span(move || {
                openssl_negotiated_alpn(&hostname, use_sni, &wire, std_stream)
            }),
            "ALPN OpenSSL probe task failed",
        )
        .await
    }

    /// Test for SPDY support (legacy HTTP/2 predecessor)
    pub async fn test_spdy(&self) -> Result<bool> {
        let spdy_protocols = vec![b"spdy/3.1".to_vec(), b"spdy/3".to_vec(), b"spdy/2".to_vec()];
        let mut saw_conclusive_probe = false;
        let mut saw_inconclusive_probe = false;

        for proto in spdy_protocols {
            match self.test_protocol(vec![proto.clone()]).await? {
                AlpnProbeOutcome::Negotiated(negotiated) if negotiated.starts_with("spdy/") => {
                    return Ok(true);
                }
                AlpnProbeOutcome::Negotiated(_) | AlpnProbeOutcome::NotNegotiated => {
                    saw_conclusive_probe = true;
                }
                AlpnProbeOutcome::Inconclusive => saw_inconclusive_probe = true,
            }
        }

        if saw_inconclusive_probe && !saw_conclusive_probe {
            return Err(crate::TlsError::Other(
                "SPDY support inconclusive - no complete TLS ALPN probe succeeded".to_string(),
            ));
        }

        Ok(false)
    }

    /// Get comprehensive ALPN report
    pub async fn get_comprehensive_report(&self) -> Result<AlpnReport> {
        let alpn_result = self.test_alpn().await?;
        let (spdy_supported, spdy_inconclusive) = match self.test_spdy().await {
            Ok(supported) => (supported, false),
            Err(_) => (false, true),
        };
        let mut recommendations = self.generate_recommendations(&alpn_result, spdy_supported);
        if spdy_inconclusive {
            recommendations.push("SPDY support inconclusive - retry the probe".to_string());
        }
        let inconclusive = alpn_result.inconclusive || spdy_inconclusive;

        Ok(AlpnReport {
            alpn_enabled: !alpn_result.supported_protocols.is_empty(),
            alpn_result,
            spdy_supported,
            recommendations,
            inconclusive,
        })
    }

    /// Generate recommendations based on ALPN support
    fn generate_recommendations(&self, result: &AlpnResult, spdy: bool) -> Vec<String> {
        let mut recommendations = Vec::new();

        if result.inconclusive {
            recommendations.push("ALPN support inconclusive - retry the probe".to_string());
        }
        // HTTP/2 and SPDY advice is for web servers: a mail, directory or
        // database service behind STARTTLS (or on SMTPS) serves no HTTP, and
        // testssl.sh skips its ALPN/HTTP2 check for STARTTLS services.
        if self.starttls.is_some() || self.non_http_service {
            return recommendations;
        }
        if result.inconclusive {
            // Already reported above.
        } else if !result.http2_supported {
            recommendations
                .push("Consider enabling HTTP/2 (h2) for better performance".to_string());
        } else {
            recommendations.push("✓ HTTP/2 is enabled - good for performance".to_string());
        }

        if spdy {
            recommendations.push("SPDY is deprecated - migrate to HTTP/2".to_string());
        }

        if result.supported_protocols.is_empty() && !result.inconclusive {
            recommendations.push(
                "ALPN is not enabled - consider enabling for protocol negotiation".to_string(),
            );
        }

        recommendations
    }
}

/// The ALPN protocol list in its wire format (RFC 7301 §3.1): each name
/// prefixed with its one-byte length.
fn alpn_wire_format(protocols: &[Vec<u8>]) -> Vec<u8> {
    let mut wire = Vec::new();
    for protocol in protocols {
        // Protocol names here are fixed short literals (h2, http/1.1, spdy/3).
        wire.push(protocol.len() as u8);
        wire.extend_from_slice(protocol);
    }
    wire
}

/// Handshakes through OpenSSL with every legacy suite and version allowed and
/// returns the protocol the server selected.
fn openssl_negotiated_alpn(
    hostname: &str,
    use_sni: bool,
    wire: &[u8],
    stream: std::net::TcpStream,
) -> Result<Option<String>> {
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};

    let mut builder = SslConnector::builder(SslMethod::tls())?;
    builder.set_verify(SslVerifyMode::NONE);
    crate::utils::legacy_openssl::accept_legacy_servers(&mut builder)?;
    builder.set_alpn_protos(wire)?;
    let tls = builder
        .build()
        .configure()?
        .use_server_name_indication(use_sni)
        .connect(hostname, stream)
        .map_err(|error| crate::TlsError::InvalidHandshake {
            details: format!("ALPN OpenSSL handshake failed: {error}"),
        })?;
    Ok(tls
        .ssl()
        .selected_alpn_protocol()
        .map(|protocol| String::from_utf8_lossy(protocol).into_owned()))
}

/// Whether a failed handshake was the server's RFC 7301 `no_application_protocol` alert.
fn server_rejected_alpn(error: &std::io::Error) -> bool {
    matches!(
        error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>()),
        Some(rustls::Error::AlertReceived(
            rustls::AlertDescription::NoApplicationProtocol
        ))
    )
}

fn build_http3_client(host: &str, address: std::net::SocketAddr) -> Result<reqwest::Client> {
    let builder = reqwest::Client::builder()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10));
    // An IP-literal URL is dialled directly; only a DNS name needs pinning to
    // the probed address.
    let builder = if host.parse::<std::net::IpAddr>().is_ok() {
        builder
    } else {
        builder.resolve(host, address)
    };
    builder
        .build()
        .map_err(|error| crate::TlsError::Other(format!("HTTP/3 client setup failed: {error}")))
}

/// Comprehensive ALPN report
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlpnReport {
    pub alpn_enabled: bool,
    pub alpn_result: AlpnResult,
    pub spdy_supported: bool,
    pub recommendations: Vec<String>,
    #[serde(default)]
    pub inconclusive: bool,
}

impl AlpnReport {
    /// Whether ALPN is supported: `None` when no protocol was negotiated and
    /// no ALPN probe completed, which is not the same as a server without ALPN.
    pub fn support(&self) -> Option<bool> {
        if self.alpn_enabled {
            Some(true)
        } else if self.alpn_result.inconclusive {
            None
        } else {
            Some(false)
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn http3_client_setup_error_is_mapped_to_a_diagnostic() {
        let error = build_http3_client(
            "invalid host name",
            "127.0.0.1:443"
                .parse()
                .expect("socket address should parse"),
        )
        .expect_err("invalid DNS hostnames should fail while building the client");

        assert!(error.to_string().contains("HTTP/3 client setup failed"));
    }

    #[tokio::test]
    async fn http3_error_category_distinguishes_timeout_and_request_failures() {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(20))
            .build()
            .expect("test HTTP client should build");
        let request_error = client
            .get("not a URL")
            .send()
            .await
            .expect_err("invalid URL should fail before connecting");
        assert_eq!(http3_error_category(&request_error), "request");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("TCP fixture should bind");
        let address = listener
            .local_addr()
            .expect("TCP fixture should have an address");
        drop(listener);
        let refusing_client = reqwest::Client::builder()
            .timeout(crate::utils::test_support::refusal_timeout(
                Duration::from_millis(20),
            ))
            .build()
            .expect("test HTTP client should build");
        let connect_error = refusing_client
            .get(format!("http://{address}"))
            .send()
            .await
            .expect_err("closed local port should fail to connect");
        assert_eq!(http3_error_category(&connect_error), "connect");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("HTTP fixture should bind");
        let address = listener
            .local_addr()
            .expect("fixture should have an address");
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.expect("request should connect");
            tokio::time::sleep(Duration::from_millis(100)).await;
        });
        let timeout_error = client
            .get(format!("http://{address}"))
            .send()
            .await
            .expect_err("the fixture should time out before sending a response");
        assert_eq!(http3_error_category(&timeout_error), "timeout");
        server.await.expect("HTTP fixture should stop");
    }

    #[tokio::test]
    async fn http3_probe_reports_closed_loopback_port_as_inconclusive() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("UDP socket should bind");
        let port = socket
            .local_addr()
            .expect("socket should have an address")
            .port();
        drop(socket);
        let target = Target::with_ips(
            "example.test".to_string(),
            port,
            vec!["127.0.0.1".parse().expect("loopback IP should parse")],
        )
        .expect("loopback target should build");

        let outcome = AlpnTester::new(target)
            .test_http3()
            .await
            .expect("a refused HTTP/3 connection should be inconclusive");

        assert_eq!(outcome, AlpnProbeOutcome::Inconclusive);
    }

    /// Serve one HTTP/3 request on loopback and report the SNI the client's
    /// QUIC handshake carried and the request's `:authority`.
    async fn spawn_local_h3_server() -> (
        std::net::SocketAddr,
        tokio::task::JoinHandle<(Option<String>, Option<String>)>,
    ) {
        crate::utils::insecure_tls::ensure_ring_provider();
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("test certificate should be generated");
        let key = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()),
        );
        let mut tls_config = rustls::ServerConfig::builder_with_provider(Arc::new(
            crate::utils::rustls_provider::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 should be available")
        .with_no_client_auth()
        .with_single_cert(vec![certificate.cert.der().clone()], key)
        .expect("test QUIC certificate should be valid");
        tls_config.max_early_data_size = u32::MAX;
        tls_config.alpn_protocols = vec![b"h3".to_vec()];
        let quic_config = h3_quinn::quinn::ServerConfig::with_crypto(Arc::new(
            h3_quinn::quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)
                .expect("TLS configuration should be valid for QUIC"),
        ));
        let endpoint = h3_quinn::quinn::Endpoint::server(
            quic_config,
            "127.0.0.1:0"
                .parse()
                .expect("loopback address should parse"),
        )
        .expect("QUIC endpoint should bind");
        let address = endpoint
            .local_addr()
            .expect("QUIC endpoint should expose its address");
        let server = tokio::spawn(async move {
            let connection = endpoint
                .accept()
                .await
                .expect("HTTP/3 client should connect")
                .await
                .expect("QUIC handshake should complete");
            let sni = connection
                .handshake_data()
                .and_then(|data| {
                    data.downcast::<h3_quinn::quinn::crypto::rustls::HandshakeData>()
                        .ok()
                })
                .and_then(|data| data.server_name);
            let mut connection = h3::server::Connection::<_, bytes::Bytes>::new(
                h3_quinn::Connection::new(connection),
            )
            .await
            .expect("HTTP/3 connection should initialize");
            let request = connection
                .accept()
                .await
                .expect("HTTP/3 request should arrive")
                .expect("client should send a request");
            let (request, mut stream) = request
                .resolve_request()
                .await
                .expect("HTTP/3 request should be valid");
            let authority = request.uri().authority().map(ToString::to_string);
            stream
                .send_response(
                    http::Response::builder()
                        .status(http::StatusCode::OK)
                        .body(())
                        .expect("HTTP/3 response should be valid"),
                )
                .await
                .expect("HTTP/3 response should be sent");
            stream
                .send_data(bytes::Bytes::from_static(b"ok"))
                .await
                .expect("HTTP/3 response body should be sent");
            stream
                .finish()
                .await
                .expect("HTTP/3 response stream should finish");
            let _ = tokio::time::timeout(Duration::from_secs(2), connection.accept()).await;
            (sni, authority)
        });
        (address, server)
    }

    #[tokio::test]
    async fn http3_probe_completes_request_against_local_quic_server() {
        let (address, server) = spawn_local_h3_server().await;
        let target = Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()])
            .expect("loopback target should be valid");

        assert_eq!(
            AlpnTester::new(target)
                .test_http3()
                .await
                .expect("HTTP/3 request should complete"),
            AlpnProbeOutcome::Negotiated("h3".to_string())
        );
        let (sni, authority) = server.await.expect("HTTP/3 server should finish");
        assert_eq!(sni.as_deref(), Some("localhost"));
        assert_eq!(
            authority,
            Some(format!("localhost:{}", address.port())),
            "without an override the request authority is the target host"
        );
    }

    #[tokio::test]
    async fn http3_probe_sends_sni_override_as_sni_and_authority() {
        let (address, server) = spawn_local_h3_server().await;
        let target = Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()])
            .expect("loopback target should be valid");

        assert_eq!(
            AlpnTester::new(target)
                .with_sni(Some("vhost.example".to_string()))
                .test_http3()
                .await
                .expect("HTTP/3 request should complete"),
            AlpnProbeOutcome::Negotiated("h3".to_string())
        );
        let (sni, authority) = server.await.expect("HTTP/3 server should finish");
        assert_eq!(sni.as_deref(), Some("vhost.example"));
        assert_eq!(authority, Some(format!("vhost.example:{}", address.port())));
    }

    #[tokio::test]
    async fn http3_probe_of_ip_literal_sends_no_sni() {
        let (address, server) = spawn_local_h3_server().await;
        let target = Target::with_ips(address.ip().to_string(), address.port(), vec![address.ip()])
            .expect("loopback target should be valid");

        assert_eq!(
            AlpnTester::new(target)
                .test_http3()
                .await
                .expect("HTTP/3 request should complete"),
            AlpnProbeOutcome::Negotiated("h3".to_string())
        );
        let (sni, authority) = server.await.expect("HTTP/3 server should finish");
        assert_eq!(sni, None, "an IP literal must not be sent as SNI");
        assert_eq!(authority, Some(address.to_string()));
    }

    #[tokio::test]
    async fn tcp_alpn_probe_sends_sni_override() {
        use crate::vulnerabilities::test_support::{sni_capture_target, spawn_sni_capture};

        let (addr, captured) = spawn_sni_capture().await;
        let _ = AlpnTester::new(sni_capture_target(addr))
            .with_sni(Some("vhost.example".to_string()))
            .test_protocol(vec![b"h2".to_vec()])
            .await
            .expect("probe should finish");
        assert_eq!(
            captured
                .await
                .expect("capture task should finish")
                .as_deref(),
            Some("vhost.example")
        );

        let (addr, captured) = spawn_sni_capture().await;
        let _ = AlpnTester::new(sni_capture_target(addr))
            .test_protocol(vec![b"h2".to_vec()])
            .await
            .expect("probe should finish");
        assert_eq!(
            captured
                .await
                .expect("capture task should finish")
                .as_deref(),
            Some("localhost")
        );

        let (addr, captured) = spawn_sni_capture().await;
        let ip_target =
            Target::with_ips(addr.ip().to_string(), addr.port(), vec![addr.ip()]).unwrap();
        let _ = AlpnTester::new(ip_target)
            .test_protocol(vec![b"h2".to_vec()])
            .await
            .expect("probe should finish");
        assert_eq!(captured.await.expect("capture task should finish"), None);
    }

    #[tokio::test]
    async fn tcp_alpn_probe_reports_completed_handshake_without_negotiation() {
        let _ = crate::utils::rustls_provider::install_default();
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("test certificate should be generated");
        let key = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()),
        );
        let server_config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.cert.der().clone()], key)
            .expect("test TLS server configuration should be valid");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("TLS listener should bind");
        let address = listener
            .local_addr()
            .expect("TLS listener should expose its address");
        let server = tokio::spawn(async move {
            let (stream, _) = listener
                .accept()
                .await
                .expect("TLS connection should be accepted");
            acceptor
                .accept(stream)
                .await
                .expect("TLS handshake should complete without ALPN");
        });
        let target = Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()])
            .expect("loopback target should be valid");

        let outcome = AlpnTester::new(target)
            .test_protocol(vec![b"h2".to_vec()])
            .await
            .expect("completed TLS handshake should be conclusive");

        server.await.expect("TLS server should finish");
        assert_eq!(outcome, AlpnProbeOutcome::NotNegotiated);
    }

    #[tokio::test]
    async fn tcp_alpn_probe_reports_inconclusive_when_peer_closes_during_handshake() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("TCP listener should bind");
        let address = listener
            .local_addr()
            .expect("listener address should exist");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("TLS client should connect");
            drop(stream);
        });
        let target = Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()])
            .expect("loopback target should be valid");

        let outcome = AlpnTester::new(target)
            .test_protocol(vec![b"h2".to_vec()])
            .await
            .expect("a failed TLS handshake should be inconclusive");

        server.await.expect("TCP fixture should finish");
        assert_eq!(outcome, AlpnProbeOutcome::Inconclusive);
    }

    #[tokio::test]
    async fn comprehensive_report_preserves_inconclusive_spdy_probe() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("TCP listener should bind");
        let port = listener
            .local_addr()
            .expect("listener address should exist")
            .port();
        drop(listener);
        let target = Target::with_ips(
            "example.test".to_string(),
            port,
            vec!["127.0.0.1".parse().expect("loopback IP should parse")],
        )
        .expect("loopback target should build");

        let report = AlpnTester::new(target)
            .get_comprehensive_report()
            .await
            .expect("closed ports should produce an inconclusive report");

        assert!(!report.spdy_supported);
        assert!(report.inconclusive);
        assert!(
            report
                .recommendations
                .iter()
                .any(|recommendation| { recommendation.contains("SPDY support inconclusive") })
        );
    }

    #[test]
    fn test_alpn_tester_creation() {
        let target = Target::with_ips(
            "example.com".to_string(),
            443,
            vec!["93.184.216.34".parse().unwrap()],
        )
        .unwrap();

        let tester = AlpnTester::new(target);
        assert_eq!(tester.target.hostname, "example.com");
    }

    #[test]
    fn probe_outcomes_report_negotiated_protocol_support_and_preference() {
        let result = AlpnTester::result_from_probe_outcomes(
            AlpnProbeOutcome::Negotiated("h2".to_string()),
            AlpnProbeOutcome::Negotiated("http/1.1".to_string()),
            AlpnProbeOutcome::Negotiated("h3".to_string()),
            AlpnProbeOutcome::Negotiated("h2".to_string()),
        );

        assert!(result.http2_supported);
        assert!(result.http3_supported);
        assert!(!result.inconclusive);
        assert_eq!(result.supported_protocols, ["h2", "http/1.1", "h3"]);
        assert_eq!(result.negotiated_protocol.as_deref(), Some("h2"));
        assert!(
            result
                .details
                .iter()
                .any(|detail| detail.contains("HTTP/2"))
        );
        assert!(
            result
                .details
                .iter()
                .any(|detail| detail.contains("HTTP/1.1"))
        );
        assert!(
            result
                .details
                .iter()
                .any(|detail| detail.contains("HTTP/3"))
        );
        assert!(
            result
                .details
                .iter()
                .any(|detail| detail.contains("prefers"))
        );
    }

    #[test]
    fn probe_outcomes_report_unsupported_protocols_without_inconclusive_status() {
        let result = AlpnTester::result_from_probe_outcomes(
            AlpnProbeOutcome::Negotiated("spdy/3".to_string()),
            AlpnProbeOutcome::Negotiated("spdy/3".to_string()),
            AlpnProbeOutcome::NotNegotiated,
            AlpnProbeOutcome::NotNegotiated,
        );

        assert!(!result.http2_supported);
        assert!(!result.http3_supported);
        assert!(result.supported_protocols.is_empty());
        assert!(result.negotiated_protocol.is_none());
        assert!(!result.inconclusive);
        assert!(
            result
                .details
                .iter()
                .any(|detail| detail.contains("was not negotiated"))
        );
        assert!(
            result
                .details
                .iter()
                .any(|detail| detail.contains("not enabled"))
        );
    }

    #[test]
    fn probe_outcomes_are_only_inconclusive_when_no_protocol_succeeded() {
        let result = AlpnTester::result_from_probe_outcomes(
            AlpnProbeOutcome::Inconclusive,
            AlpnProbeOutcome::NotNegotiated,
            AlpnProbeOutcome::Inconclusive,
            AlpnProbeOutcome::Inconclusive,
        );

        assert!(result.inconclusive);
        assert!(result.supported_protocols.is_empty());
        assert!(
            result
                .details
                .iter()
                .any(|detail| detail.contains("HTTP/3 probe inconclusive"))
        );
        assert!(
            result
                .details
                .iter()
                .any(|detail| detail.contains("ALPN support inconclusive"))
        );

        let partial = AlpnTester::result_from_probe_outcomes(
            AlpnProbeOutcome::Negotiated("h2".to_string()),
            AlpnProbeOutcome::Inconclusive,
            AlpnProbeOutcome::NotNegotiated,
            AlpnProbeOutcome::NotNegotiated,
        );
        assert!(!partial.inconclusive);
        assert_eq!(partial.supported_protocols, ["h2"]);
        // An HTTP/3 answer that was not an h3 request (STARTTLS) is not unknown.
        assert!(!partial.http3_inconclusive);
    }

    /// Regression: a server without ALPN and without a QUIC listener
    /// (`openssl s_server -www`) answered every TLS ALPN probe, but the
    /// failed HTTP/3 request made the whole ALPN result inconclusive.
    #[test]
    fn failed_http3_request_does_not_make_tls_alpn_inconclusive() {
        let result = AlpnTester::result_from_probe_outcomes(
            AlpnProbeOutcome::NotNegotiated,
            AlpnProbeOutcome::NotNegotiated,
            AlpnProbeOutcome::Inconclusive,
            AlpnProbeOutcome::NotNegotiated,
        );

        assert!(!result.inconclusive);
        assert!(!result.http3_supported);
        assert!(result.http3_inconclusive);
        assert!(
            result
                .details
                .iter()
                .any(|detail| detail.contains("HTTP/3 probe inconclusive"))
        );
        assert!(
            result
                .details
                .iter()
                .any(|detail| detail.contains("ALPN not enabled"))
        );
    }

    #[test]
    fn test_alpn_result() {
        let result = AlpnResult {
            supported_protocols: vec!["h2".to_string()],
            http2_supported: true,
            http3_supported: false,
            http3_inconclusive: false,
            negotiated_protocol: Some("h2".to_string()),
            details: vec![],
            inconclusive: false,
        };

        assert!(result.http2_supported);
        assert_eq!(result.supported_protocols.len(), 1);
    }

    #[test]
    fn test_generate_recommendations() {
        let target = Target::with_ips(
            "example.com".to_string(),
            443,
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap();
        let tester = AlpnTester::new(target);

        let mut result = AlpnResult {
            supported_protocols: Vec::new(),
            http2_supported: false,
            http3_supported: false,
            http3_inconclusive: false,
            negotiated_protocol: None,
            details: Vec::new(),
            inconclusive: false,
        };

        let recs = tester.generate_recommendations(&result, true);
        assert!(recs.iter().any(|r| r.contains("HTTP/2")));
        assert!(recs.iter().any(|r| r.contains("SPDY is deprecated")));
        assert!(recs.iter().any(|r| r.contains("ALPN is not enabled")));

        result.supported_protocols = vec!["h2".to_string()];
        result.http2_supported = true;
        let recs = tester.generate_recommendations(&result, false);
        assert!(recs.iter().any(|r| r.contains("HTTP/2 is enabled")));
        assert!(!recs.iter().any(|r| r.contains("ALPN is not enabled")));
    }

    #[test]
    fn test_alpn_result_serde_roundtrip() {
        let result = AlpnResult {
            supported_protocols: vec!["h2".to_string(), "http/1.1".to_string()],
            http2_supported: true,
            http3_supported: false,
            http3_inconclusive: false,
            negotiated_protocol: Some("h2".to_string()),
            details: vec!["detail".to_string()],
            inconclusive: false,
        };

        let json = serde_json::to_string(&result).expect("serialize");
        let decoded: AlpnResult = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded.supported_protocols, result.supported_protocols);
        assert_eq!(decoded.http2_supported, result.http2_supported);
        assert_eq!(decoded.http3_supported, result.http3_supported);
        assert_eq!(decoded.negotiated_protocol, result.negotiated_protocol);
        assert_eq!(decoded.details, result.details);
    }

    #[test]
    fn test_starttls_configuration_is_stored() {
        let target = Target::with_ips(
            "example.com".to_string(),
            443,
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap();

        let tester = AlpnTester::new(target)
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
    fn test_generate_recommendations_alpn_enabled_without_http2() {
        let target = Target::with_ips(
            "example.com".to_string(),
            443,
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap();
        let tester = AlpnTester::new(target);

        let result = AlpnResult {
            supported_protocols: vec!["http/1.1".to_string()],
            http2_supported: false,
            http3_supported: false,
            http3_inconclusive: false,
            negotiated_protocol: None,
            details: Vec::new(),
            inconclusive: false,
        };

        let recs = tester.generate_recommendations(&result, false);
        assert!(recs.iter().any(|r| r.contains("Consider enabling HTTP/2")));
        assert!(!recs.iter().any(|r| r.contains("ALPN is not enabled")));
    }

    /// An SMTP, IMAP or SMTPS service serves no HTTP: it gets no advice to
    /// enable HTTP/2 or ALPN.
    #[test]
    fn non_http_services_get_no_http2_advice() {
        let target = Target::with_ips(
            "mx.example.com".to_string(),
            25,
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap();
        let none = AlpnResult {
            supported_protocols: Vec::new(),
            http2_supported: false,
            http3_supported: false,
            http3_inconclusive: false,
            negotiated_protocol: None,
            details: Vec::new(),
            inconclusive: false,
        };
        let starttls = AlpnTester::new(target.clone())
            .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP), None);
        assert!(starttls.generate_recommendations(&none, true).is_empty());
        let smtps = AlpnTester::new(target.clone()).with_non_http_service(true);
        assert!(smtps.generate_recommendations(&none, false).is_empty());
        // An inconclusive probe is still reported.
        let inconclusive = AlpnResult {
            inconclusive: true,
            ..none.clone()
        };
        assert_eq!(
            smtps.generate_recommendations(&inconclusive, false),
            ["ALPN support inconclusive - retry the probe"]
        );
        // A web server still is.
        let web = AlpnTester::new(target);
        assert!(
            web.generate_recommendations(&none, false)
                .iter()
                .any(|r| r.contains("Consider enabling HTTP/2"))
        );
    }

    #[test]
    fn test_alpn_report_serde_roundtrip() {
        let report = AlpnReport {
            alpn_enabled: true,
            alpn_result: AlpnResult {
                supported_protocols: vec!["h2".to_string()],
                http2_supported: true,
                http3_supported: false,
                http3_inconclusive: false,
                negotiated_protocol: Some("h2".to_string()),
                details: vec!["detail".to_string()],
                inconclusive: false,
            },
            spdy_supported: false,
            recommendations: vec!["ok".to_string()],
            inconclusive: false,
        };

        let json = serde_json::to_string(&report).expect("serialize");
        let decoded: AlpnReport = serde_json::from_str(&json).expect("deserialize");
        assert!(decoded.alpn_enabled);
        assert_eq!(decoded.alpn_result.supported_protocols.len(), 1);
        assert_eq!(decoded.recommendations.len(), 1);
    }

    #[test]
    fn test_alpn_report_disabled_has_no_protocols() {
        let report = AlpnReport {
            alpn_enabled: false,
            alpn_result: AlpnResult {
                supported_protocols: Vec::new(),
                http2_supported: false,
                http3_supported: false,
                http3_inconclusive: false,
                negotiated_protocol: None,
                details: vec!["none".to_string()],
                inconclusive: false,
            },
            spdy_supported: false,
            recommendations: vec![],
            inconclusive: false,
        };
        assert!(!report.alpn_enabled);
        assert!(report.alpn_result.supported_protocols.is_empty());
    }

    #[tokio::test]
    async fn test_http3_is_not_applicable_to_starttls() {
        let target = Target::with_ips(
            "example.com".to_string(),
            443,
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap();
        let tester = AlpnTester::new(target)
            .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP), None);

        assert_eq!(
            tester.test_http3().await.unwrap(),
            AlpnProbeOutcome::NotNegotiated
        );
    }

    #[tokio::test]
    async fn alpn_probe_reports_negotiated_and_unnegotiated_local_tls_results() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("test certificate should be generated");
        let key = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()),
        );
        let mut config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.cert.der().clone()], key)
            .expect("test TLS server configuration should be valid");
        let mut no_alpn_config = config.clone();
        no_alpn_config.alpn_protocols.clear();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let acceptors = [
            no_alpn_config.clone(),
            config,
            no_alpn_config.clone(),
            no_alpn_config.clone(),
            no_alpn_config.clone(),
            no_alpn_config.clone(),
            no_alpn_config.clone(),
            no_alpn_config.clone(),
            no_alpn_config.clone(),
            no_alpn_config.clone(),
            no_alpn_config,
        ]
        .map(|config| tokio_rustls::TlsAcceptor::from(Arc::new(config)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("TLS listener should bind");
        let address = listener
            .local_addr()
            .expect("TLS listener should expose its address");
        let server = tokio::spawn(async move {
            let mut negotiated = Vec::new();
            for acceptor in acceptors {
                let (stream, _) = listener
                    .accept()
                    .await
                    .expect("TLS connection should be accepted");
                let tls = acceptor
                    .accept(stream)
                    .await
                    .expect("TLS handshake should succeed");
                negotiated.push(tls.get_ref().1.alpn_protocol().map(ToOwned::to_owned));
            }
            negotiated
        });
        let target = Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()])
            .expect("loopback target should be valid");
        let tester = AlpnTester::new(target);

        assert_eq!(
            tester
                .test_protocol(vec![b"http/1.1".to_vec()])
                .await
                .expect("TLS handshake without ALPN overlap should succeed"),
            AlpnProbeOutcome::NotNegotiated
        );
        assert_eq!(
            tester
                .test_protocol(vec![b"h2".to_vec()])
                .await
                .expect("TLS handshake with ALPN overlap should succeed"),
            AlpnProbeOutcome::Negotiated("h2".to_string())
        );
        assert!(
            !tester
                .test_spdy()
                .await
                .expect("completed probes without SPDY should be conclusive")
        );
        let report = tester
            .get_comprehensive_report()
            .await
            .expect("completed ALPN and SPDY probes should produce a report");
        assert!(!report.spdy_supported);
        // HTTP/3 is unavailable on the TCP-only fixture: unknown, but the
        // completed TLS probes still decide ALPN support.
        assert!(!report.inconclusive);
        assert!(
            report
                .alpn_result
                .details
                .iter()
                .any(|detail| detail.contains("HTTP/3 probe inconclusive"))
        );
        assert!(
            report
                .recommendations
                .iter()
                .all(|recommendation| { !recommendation.contains("SPDY support inconclusive") })
        );
        assert_eq!(
            server.await.expect("TLS server should finish"),
            [
                None,
                Some(b"h2".to_vec()),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            ]
        );
    }

    /// Regression: the rustls ALPN probe offered classical groups only, so a
    /// server whose only group is X25519MLKEM768 failed the handshake and the
    /// probe fell back to a second (OpenSSL) connection or stayed inconclusive.
    #[tokio::test]
    async fn alpn_probe_negotiates_on_post_quantum_only_server() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("test certificate should be generated");
        let key = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()),
        );
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 should be supported")
            .with_no_client_auth()
            .with_single_cert(vec![certificate.cert.der().clone()], key)
            .expect("test TLS server configuration should be valid");
        config.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("TLS listener should bind");
        let address = listener
            .local_addr()
            .expect("TLS listener should expose its address");
        let server = tokio::spawn(async move {
            let (stream, _) = listener
                .accept()
                .await
                .expect("TLS connection should be accepted");
            let tls = acceptor.accept(stream).await?;
            Ok::<_, std::io::Error>(tls.get_ref().1.alpn_protocol().map(ToOwned::to_owned))
        });
        let target = Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()])
            .expect("loopback target should be valid");
        let tester = AlpnTester::new(target);

        assert_eq!(
            tester
                .test_protocol(vec![b"h2".to_vec()])
                .await
                .expect("ALPN probe should run"),
            AlpnProbeOutcome::Negotiated("h2".to_string())
        );
        assert_eq!(
            server
                .await
                .expect("TLS server should finish")
                .expect("the first ALPN handshake should complete"),
            Some(b"h2".to_vec())
        );
    }

    #[tokio::test]
    async fn spdy_probe_is_conclusive_when_server_rejects_with_no_application_protocol() {
        // Regression: nginx (and rustls) answer an ALPN list with no overlap
        // with a no_application_protocol alert; the SPDY and h2 probes used to
        // count that as an incomplete probe and report SPDY "inconclusive".
        crate::utils::insecure_tls::ensure_ring_provider();
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("test certificate should be generated");
        let key = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()),
        );
        let mut config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.cert.der().clone()], key)
            .expect("test TLS server configuration should be valid");
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("TLS listener should bind");
        let address = listener
            .local_addr()
            .expect("TLS listener should expose its address");
        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let (stream, _) = listener.accept().await.expect("connection accepted");
                acceptor
                    .accept(stream)
                    .await
                    .expect_err("no ALPN overlap must abort the handshake");
            }
        });
        let target = Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()])
            .expect("loopback target should be valid");
        let tester = AlpnTester::new(target);

        assert!(
            !tester
                .test_spdy()
                .await
                .expect("a no_application_protocol alert is a conclusive answer")
        );
        assert_eq!(
            tester
                .test_protocol(vec![b"h2".to_vec()])
                .await
                .expect("probe should complete"),
            AlpnProbeOutcome::NotNegotiated
        );
        server.await.expect("TLS server should finish");
    }

    #[tokio::test]
    async fn spdy_probe_reports_support_when_server_selects_spdy() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("test certificate should be generated");
        let key = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()),
        );
        let mut config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.cert.der().clone()], key)
            .expect("test TLS server configuration should be valid");
        config.alpn_protocols = vec![b"spdy/3.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("TLS listener should bind");
        let address = listener
            .local_addr()
            .expect("TLS listener should expose its address");
        let server = tokio::spawn(async move {
            let (stream, _) = listener
                .accept()
                .await
                .expect("TLS connection should be accepted");
            let tls = acceptor
                .accept(stream)
                .await
                .expect("TLS handshake should succeed");
            tls.get_ref().1.alpn_protocol().map(ToOwned::to_owned)
        });
        let target = Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()])
            .expect("loopback target should be valid");

        assert!(
            AlpnTester::new(target)
                .test_spdy()
                .await
                .expect("a server selecting SPDY should be a conclusive probe")
        );
        assert_eq!(
            server.await.expect("TLS server should finish"),
            Some(b"spdy/3.1".to_vec())
        );
    }

    #[tokio::test]
    async fn test_alpn_closed_target_is_inconclusive() {
        use std::{
            io::Write,
            sync::{Arc, Mutex},
        };
        use tracing::instrument::WithSubscriber;
        use tracing_subscriber::fmt::MakeWriter;

        #[derive(Clone)]
        struct Output(Arc<Mutex<Vec<u8>>>);
        struct Writer(Arc<Mutex<Vec<u8>>>);

        impl Write for Writer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> MakeWriter<'a> for Output {
            type Writer = Writer;

            fn make_writer(&'a self) -> Self::Writer {
                Writer(self.0.clone())
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        drop(listener);

        let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
            .expect("target should build");
        let tester = AlpnTester::new(target);
        let output = Output(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(output.clone())
            .finish();

        let result = tester
            .test_alpn()
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .expect("ALPN probe should return a result");

        assert!(result.inconclusive);
        assert!(result.supported_protocols.is_empty());
        assert!(!result.details.iter().any(|d| d.contains("not enabled")));

        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event = output
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|event| event["fields"]["event_name"] == "http3.request.inconclusive")
            .expect("HTTP/3 failure event should be emitted");
        assert_eq!(event["fields"]["outcome"], "inconclusive");
        let category = event["fields"]["error_category"]
            .as_str()
            .expect("error category should be a string");
        assert!(
            ["timeout", "connect", "request"].contains(&category),
            "{category}"
        );
        assert!(!event.to_string().contains("localhost"));
    }

    #[tokio::test]
    async fn alpn_starttls_connection_failure_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let address = listener.local_addr().expect("local address should exist");
        drop(listener);
        let target = Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()])
            .expect("loopback target should build");
        let tester = AlpnTester::new(target)
            .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP), None);

        let outcome = tester
            .test_protocol(vec![b"h2".to_vec()])
            .await
            .expect("STARTTLS connection failures should be inconclusive");

        assert_eq!(outcome, AlpnProbeOutcome::Inconclusive);
    }

    #[tokio::test]
    async fn alpn_probe_negotiates_protocol_after_local_smtp_starttls() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        crate::utils::insecure_tls::ensure_ring_provider();
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("test certificate should be generated");
        let key = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()),
        );
        let mut server_config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.cert.der().clone()], key)
            .expect("test TLS server configuration should be valid");
        server_config.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("SMTP listener should bind");
        let address = listener
            .local_addr()
            .expect("SMTP listener should expose its address");
        let server = tokio::spawn(async move {
            let (stream, _) = listener
                .accept()
                .await
                .expect("SMTP connection should be accepted");
            let mut reader = BufReader::new(stream);
            reader
                .get_mut()
                .write_all(b"220 localhost ready\r\n")
                .await
                .expect("SMTP greeting should be written");

            let mut command = String::new();
            reader
                .read_line(&mut command)
                .await
                .expect("EHLO command should be read");
            assert!(command.starts_with("EHLO "));
            reader
                .get_mut()
                .write_all(b"250-localhost\r\n250-STARTTLS\r\n250 OK\r\n")
                .await
                .expect("SMTP capabilities should be written");

            command.clear();
            reader
                .read_line(&mut command)
                .await
                .expect("STARTTLS command should be read");
            assert_eq!(command, "STARTTLS\r\n");
            reader
                .get_mut()
                .write_all(b"220 ready to start TLS\r\n")
                .await
                .expect("SMTP STARTTLS response should be written");

            acceptor
                .accept(reader.into_inner())
                .await
                .expect("TLS handshake should complete");
        });
        let target = Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()])
            .expect("loopback target should be valid");
        let tester = AlpnTester::new(target)
            .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP), None);

        assert_eq!(
            tester
                .test_protocol(vec![b"h2".to_vec()])
                .await
                .expect("ALPN should be tested after SMTP STARTTLS"),
            AlpnProbeOutcome::Negotiated("h2".to_string())
        );
        server.await.expect("SMTP and TLS fixture should finish");
    }

    #[tokio::test]
    async fn alpn_invalid_server_name_is_inconclusive_after_tcp_connect() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let address = listener.local_addr().expect("local address should exist");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("TCP should connect");
            drop(stream);
        });
        let target = Target {
            hostname: "invalid hostname".to_string(),
            port: address.port(),
            ip_addresses: vec![address.ip()],
        };

        let outcome = AlpnTester::new(target)
            .test_protocol(vec![b"h2".to_vec()])
            .await
            .expect("invalid server names should produce an inconclusive probe");
        server.await.expect("TCP fixture should finish");

        assert_eq!(outcome, AlpnProbeOutcome::Inconclusive);
    }

    #[tokio::test]
    async fn comprehensive_report_marks_spdy_failure_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let address = listener.local_addr().expect("local address should exist");
        drop(listener);
        let target = Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()])
            .expect("loopback target should build");

        let report = AlpnTester::new(target)
            .get_comprehensive_report()
            .await
            .expect("failed probes should be represented in a report");

        assert!(report.inconclusive);
        assert!(!report.spdy_supported);
        assert!(
            report
                .recommendations
                .iter()
                .any(|recommendation| { recommendation.contains("SPDY support inconclusive") })
        );
    }

    #[tokio::test]
    async fn test_spdy_closed_target_returns_inconclusive_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        drop(listener);

        let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
            .expect("target should build");
        let tester = AlpnTester::new(target);

        let err = tester
            .test_spdy()
            .await
            .expect_err("closed target should be inconclusive, not false");

        assert!(err.to_string().contains("inconclusive"));
    }

    /// Serves TLS 1.2 with one CBC suite (which rustls does not offer),
    /// selecting h2 or http/1.1 when `alpn` is set.
    fn legacy_cbc_server(alpn: bool) -> Target {
        let mut acceptor = crate::vulnerabilities::test_support::legacy_cipher_acceptor_builder(
            openssl::ssl::SslVersion::TLS1_2,
            "ECDHE-ECDSA-AES128-SHA",
        );
        if alpn {
            acceptor.set_alpn_select_callback(|_, client| {
                openssl::ssl::select_next_proto(b"\x02h2\x08http/1.1", client)
                    .ok_or(openssl::ssl::AlpnError::NOACK)
            });
        }
        let acceptor = acceptor.build();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for socket in listener.incoming().flatten() {
                drop(acceptor.accept(socket));
            }
        });
        Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .unwrap()
    }

    /// Regression: ALPN was probed only through rustls, so a server limited
    /// to CBC suites (or TLS 1.0/1.1, or DHE) came out inconclusive.
    #[tokio::test]
    async fn legacy_only_server_alpn_is_probed_through_openssl() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let result = AlpnTester::new(legacy_cbc_server(true))
            .test_alpn()
            .await
            .unwrap();
        assert!(!result.inconclusive, "{result:?}");
        assert!(result.http2_supported, "{result:?}");
        assert_eq!(result.negotiated_protocol.as_deref(), Some("h2"));

        let tester = AlpnTester::new(legacy_cbc_server(false));
        let addr = tester.probe_addr().unwrap();
        assert_eq!(
            tester
                .test_protocol_on_addr(
                    addr,
                    &[b"h2".to_vec()],
                    crate::utils::insecure_tls::insecure_post_quantum_client_config().unwrap()
                )
                .await,
            AlpnProbeOutcome::NotNegotiated
        );

        let closed = crate::vulnerabilities::test_support::spawn_dummy_server(2).await;
        let tester = AlpnTester::new(
            Target::with_ips("localhost".to_string(), closed.port(), vec![closed.ip()]).unwrap(),
        );
        assert_eq!(
            tester.test_protocol_legacy(closed, &[b"h2".to_vec()]).await,
            AlpnProbeOutcome::Inconclusive
        );
    }
}
