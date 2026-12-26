use super::{Protocol, ProtocolTestResult, ProtocolTester};
use crate::Result;
use crate::constants::TLS_RECORD_HEADER_SIZE;
use crate::protocols::handshake::ClientHelloBuilder;
use std::future::Future;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::timeout;

mod legacy_tls;
mod openssl_tls12;
mod outcome;
pub(crate) mod sslv2;
mod tls13;

pub(super) use outcome::ProtocolProbeOutcome;

#[async_trait::async_trait]
trait QuicProbeSocket: Send {
    async fn connect(&self, addr: std::net::SocketAddr) -> std::io::Result<()>;
    async fn send(&self, packet: &[u8]) -> std::io::Result<usize>;
    async fn recv(&self, buffer: &mut [u8]) -> std::io::Result<usize>;
}

#[async_trait::async_trait]
impl QuicProbeSocket for UdpSocket {
    async fn connect(&self, addr: std::net::SocketAddr) -> std::io::Result<()> {
        UdpSocket::connect(self, addr).await
    }

    async fn send(&self, packet: &[u8]) -> std::io::Result<usize> {
        UdpSocket::send(self, packet).await
    }

    async fn recv(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
        UdpSocket::recv(self, buffer).await
    }
}

/// Cipher suites offered by every raw protocol-support probe (SSLv3, TLS 1.0,
/// TLS 1.1, and the TLS 1.2 fallback).
///
/// The vendored OpenSSL build cannot negotiate SSLv3/TLS 1.0/TLS 1.1 at all,
/// and its TLS 1.2 default cipher list omits RC4, DES/3DES, NULL, EXPORT,
/// anonymous, IDEA and SEED suites, so OpenSSL-based probes would report a
/// protocol unsupported whenever the server only accepts such suites (e.g.
/// rc4.badssl.com, null.badssl.com) — a false negative that also skips the
/// protocol's cipher enumeration. Probing by wire ID is unaffected by local
/// OpenSSL limitations. The set spans ECDHE/DHE/RSA AES and Camellia CBC,
/// 3DES, RC4, DES, EXPORT, NULL and anonymous suites so a server accepting any
/// of these classes still selects one.
const RAW_PROBE_CIPHERS: &[u16] = &[
    0xc014, 0xc013, 0xc00a, 0xc009, 0x0039, 0x0033, 0x0035, 0x002f, 0x0088, 0x0045, 0x0084, 0x0041,
    0xc012, 0xc008, 0x0016, 0x000a, 0xc011, 0xc007, 0x0005, 0x0004, 0x0015, 0x0009, 0x0007, 0x0096,
    0x0014, 0x0008, 0x0006, 0x0003, 0x0062, 0x0064, 0xc019, 0xc018, 0x003a, 0x0034, 0x0089, 0x0046,
    0x001b, 0xc016, 0x0018, 0xc010, 0xc006, 0xc015, 0x003b, 0x0002, 0x0001,
];

/// AEAD suites offered first by the raw feature-detection probe (heartbeat,
/// secure renegotiation), followed by `RAW_PROBE_CIPHERS` so that servers
/// accepting only legacy suites (RC4, 3DES, AES-CBC, NULL) still answer with a
/// ServerHello instead of a `handshake_failure` alert.
const FEATURE_PROBE_AEAD_CIPHERS: &[u16] = &[
    0xc030, 0xc02c, 0xc02f, 0xc02b, 0x009f, 0x009e, 0x009d, 0x009c,
];

pub(super) fn feature_probe_ciphers() -> Vec<u16> {
    let mut ciphers = FEATURE_PROBE_AEAD_CIPHERS.to_vec();
    ciphers.extend_from_slice(RAW_PROBE_CIPHERS);
    ciphers
}

/// Flag the version a client offering every version negotiates: the highest
/// supported one. It is only known when every higher version was probed and
/// refused; an untested or inconclusive higher version leaves none flagged.
fn mark_preferred_protocol(results: &mut [ProtocolTestResult]) {
    for protocol in [
        Protocol::TLS13,
        Protocol::TLS12,
        Protocol::TLS11,
        Protocol::TLS10,
        Protocol::SSLv3,
        Protocol::SSLv2,
    ] {
        match results
            .iter_mut()
            .find(|result| result.protocol == protocol)
        {
            Some(result) if result.supported => {
                result.preferred = true;
                return;
            }
            Some(result) if !result.inconclusive => {}
            _ => return,
        }
    }
}

impl ProtocolTester {
    pub async fn test_all_protocols(&self) -> Result<Vec<ProtocolTestResult>> {
        use futures::stream::{self, StreamExt};

        let protocols_to_test = self.protocol_filter.clone().unwrap_or_else(Protocol::all);

        let mut results: Vec<ProtocolTestResult> = stream::iter(protocols_to_test)
            .map(|protocol| self.probe_or_inconclusive(protocol))
            .buffer_unordered(self.max_concurrent_probes)
            .collect::<Vec<_>>()
            .await;

        // A STARTTLS server limits the sessions one client may hold at once
        // (Postfix `smtpd_client_connection_count_limit`, Exim
        // `smtp_accept_max_per_host`) and answers the ones over the limit
        // `421` before any hello, which leaves those protocols inconclusive.
        // Each is probed again on its own, inside any such limit.
        //
        // A server that serves one connection at a time leaves the probes
        // queued behind the others unanswered within their timeout: when it
        // answered some of them, the rest are probed again one at a time
        // too, as testssl.sh probes each protocol on its own. A target that
        // answered none is left to the phase's liveness recheck.
        if self.starttls_protocol.is_some() {
            self.probe_inconclusive_again(&mut results, "starttls_session_limit")
                .await;
        } else if results.iter().any(|result| !result.inconclusive) {
            self.probe_inconclusive_again(&mut results, "probed_side_by_side")
                .await;
        }

        mark_preferred_protocol(&mut results);
        Ok(results)
    }

    /// Probe each inconclusive protocol of `results` again, one at a time
    /// (`reason`: why the probes side by side may have gone unanswered). A
    /// probe answered alone that went unanswered side by side, where the
    /// queue of those probes at the server's quiet handshake time outlasts
    /// the probe timeout, shows a server that serves one connection at a
    /// time: its backend's connections are paced to it.
    async fn probe_inconclusive_again(&self, results: &mut [ProtocolTestResult], reason: &str) {
        let side_by_side = self.max_concurrent_probes.min(results.len());
        let mut settled = false;
        for result in results
            .iter_mut()
            .filter(|result| result.inconclusive && result.protocol != Protocol::QUIC)
        {
            #[rustfmt::skip]
            tracing::debug!(event_name = "protocol.probe.retried_alone", protocol = %result.protocol, reason, "Probing an inconclusive protocol again on its own connection");
            *result = self.probe_or_inconclusive(result.protocol).await;
            settled |= !result.inconclusive;
        }
        if settled
            && let Some(pacer) = crate::utils::target_addrs::first_socket_addr(&self.target)
                .ok()
                .and_then(crate::utils::backend_pacer::for_addr)
        {
            pacer.answered_alone(side_by_side, self.read_timeout);
        }
    }

    /// Isolate per-protocol probe failures: a single protocol erroring
    /// (e.g. a connection reset or an unparseable handshake on one version)
    /// must not discard the results already collected for the others or
    /// abort the whole enumeration. This mirrors the cipher phase's
    /// per-protocol isolation. Previously `.collect::<Result<Vec<_>>>()?`
    /// propagated the first error, which — combined with feature-detection
    /// probe errors — could fail the entire protocol phase and, via the
    /// vulnerability scanner's `detect_protocols`, the whole vulnerability
    /// phase (0 results). An errored protocol is reported as inconclusive.
    async fn probe_or_inconclusive(&self, protocol: Protocol) -> ProtocolTestResult {
        match self.test_protocol(protocol).await {
            Ok(result) => result,
            Err(error) => {
                #[rustfmt::skip]
                tracing::warn!(event_name = "protocol.probe.failed", protocol = %protocol, error_type = "TlsError", error_code = error.observability_code(), outcome = "inconclusive", "Protocol probe failed; other protocol results are preserved");
                ProtocolTestResult {
                    protocol,
                    supported: false,
                    inconclusive: true,
                    preferred: false,
                    ciphers_count: 0,
                    handshake_time_ms: None,
                    heartbeat_enabled: None,
                    session_resumption_caching: None,
                    session_resumption_tickets: None,
                    secure_renegotiation: None,
                }
            }
        }
    }

    pub async fn test_protocol(&self, protocol: Protocol) -> Result<ProtocolTestResult> {
        let start = std::time::Instant::now();

        let addr = crate::utils::target_addrs::first_socket_addr(&self.target)?;
        let outcome = self.test_protocol_on_ip(protocol, addr).await?;
        let supported = outcome.is_supported();
        let inconclusive = outcome.is_inconclusive();

        let handshake_time_ms = if supported {
            Some(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX))
        } else {
            None
        };

        let heartbeat_enabled = if supported && protocol.has_server_hello_heartbeat() {
            self.detect_heartbeat_extension(protocol).await?
        } else {
            None
        };

        let (session_resumption_caching, session_resumption_tickets) =
            if supported && protocol.has_tls_extension_features() {
                self.detect_session_resumption(protocol).await
            } else {
                (None, None)
            };

        let secure_renegotiation = if supported && protocol.has_renegotiation() {
            self.detect_secure_renegotiation(protocol).await?
        } else {
            None
        };

        Ok(ProtocolTestResult {
            protocol,
            supported,
            inconclusive,
            preferred: false,
            ciphers_count: 0,
            handshake_time_ms,
            heartbeat_enabled,
            session_resumption_caching,
            session_resumption_tickets,
            secure_renegotiation,
        })
    }

    pub(super) async fn test_protocol_on_ip(
        &self,
        protocol: Protocol,
        addr: std::net::SocketAddr,
    ) -> Result<ProtocolProbeOutcome> {
        match protocol {
            Protocol::SSLv2 => self.test_sslv2_on_ip(addr).await,
            Protocol::SSLv3 | Protocol::TLS10 | Protocol::TLS11 => {
                self.test_tls_legacy_raw_on_ip(protocol, addr).await
            }
            Protocol::TLS12 => self.test_tls12_on_ip(addr).await,
            Protocol::TLS13 => self.test_tls13_on_ip(addr).await,
            Protocol::QUIC => self.test_quic_on_ip(addr).await,
        }
    }

    /// A reset of the SSLv2 hello is a refusal unless the backend throttles.
    pub(super) async fn test_sslv2_on_ip(
        &self,
        addr: std::net::SocketAddr,
    ) -> Result<ProtocolProbeOutcome> {
        settle_resets(addr, ProtocolProbeOutcome::NotSupported, || {
            self.sslv2_probe(addr)
        })
        .await
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    async fn sslv2_probe(&self, addr: std::net::SocketAddr) -> Result<ProtocolProbeOutcome> {
        let stream_result = crate::utils::network::connect_with_timeout(
            addr,
            self.connect_timeout,
            self.retry_config.as_ref(),
        )
        .await;

        match stream_result {
            Ok(mut stream) => {
                if let Some(starttls_proto) = self.starttls_protocol {
                    let negotiator = crate::starttls::protocols::get_negotiator(
                        starttls_proto,
                        self.starttls_negotiation_hostname(),
                        self.starttls_server_mode,
                    );
                    if crate::starttls::protocols::negotiate_starttls_paced(
                        addr,
                        negotiator.as_ref(),
                        &mut stream,
                        self.read_timeout,
                    )
                    .await
                    .is_err()
                    {
                        return Ok(ProtocolProbeOutcome::Inconclusive);
                    }
                }

                let client_hello = sslv2::build_client_hello()?;

                match timeout(self.read_timeout, async {
                    stream.write_all(&client_hello).await?;
                    sslv2::read_complete_record(
                        &mut stream,
                        sslv2::MAX_RECORD_WITH_HEADER,
                        self.read_timeout,
                    )
                    .await
                })
                .await
                {
                    Ok(Ok(response)) if response.len() >= 3 => {
                        let Some((header_len, record_len, record_total)) =
                            sslv2::record_shape(&response)
                        else {
                            return Ok(ProtocolProbeOutcome::NotSupported);
                        };
                        let Some(&msg_type) = response.get(header_len) else {
                            return Ok(ProtocolProbeOutcome::Inconclusive);
                        };
                        let reasonable = record_len > 0 && record_len <= 32767;
                        let complete = response.len() >= record_total;
                        // Only server-to-client SSLv2 messages prove server support.
                        // Client-only messages indicate protocol confusion, not SSLv2 support.
                        let server_message = matches!(msg_type, 0x04..=0x07);
                        if reasonable && server_message && complete {
                            Ok(ProtocolProbeOutcome::Supported)
                        } else if reasonable && server_message {
                            Ok(ProtocolProbeOutcome::Inconclusive)
                        } else {
                            Ok(ProtocolProbeOutcome::NotSupported)
                        }
                    }
                    // Clean connection close with no SSLv2 SERVER-HELLO: a server
                    // that actually spoke SSLv2 would have answered, so a close
                    // means the handshake was refused. This mirrors the
                    // legacy-TLS probe's rationale and keeps the verdict
                    // deterministic (a modern server may either send a TLS alert
                    // or just close in response to an SSLv2 hello).
                    Ok(Ok(response)) if response.is_empty() => {
                        Ok(ProtocolProbeOutcome::NotSupported)
                    }
                    // A reset/abort after the ClientHello is an active refusal.
                    Ok(Err(ref e)) if is_handshake_refusal(e) => Ok(ProtocolProbeOutcome::Reset),
                    // 1-2 byte partial reads are genuinely ambiguous transport states.
                    Ok(Ok(_)) | Ok(Err(_)) | Err(_) => Ok(ProtocolProbeOutcome::Inconclusive),
                }
            }
            _ => Ok(ProtocolProbeOutcome::Inconclusive),
        }
    }

    /// Probe SSLv3/TLS1.0/TLS1.1 support with a raw ClientHello.
    ///
    /// OpenSSL cannot be used for these versions (see `RAW_PROBE_CIPHERS`),
    /// so the ClientHello is assembled and classified at the byte level. Support
    /// is confirmed only when the server returns a ServerHello whose negotiated
    /// version equals the probed version.
    pub(super) async fn test_tls_legacy_raw_on_ip(
        &self,
        protocol: Protocol,
        addr: std::net::SocketAddr,
    ) -> Result<ProtocolProbeOutcome> {
        settle_resets(addr, ProtocolProbeOutcome::NotSupported, || {
            self.tls_legacy_raw_probe(protocol, addr)
        })
        .await
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    async fn tls_legacy_raw_probe(
        &self,
        protocol: Protocol,
        addr: std::net::SocketAddr,
    ) -> Result<ProtocolProbeOutcome> {
        let mut stream = match crate::utils::network::connect_with_timeout(
            addr,
            self.connect_timeout,
            self.retry_config.as_ref(),
        )
        .await
        {
            Ok(s) => s,
            Err(_) => return Ok(ProtocolProbeOutcome::Inconclusive),
        };

        if let Some(starttls_proto) = self.starttls_protocol {
            let negotiator = crate::starttls::protocols::get_negotiator(
                starttls_proto,
                self.starttls_negotiation_hostname(),
                self.starttls_server_mode,
            );
            if crate::starttls::protocols::negotiate_starttls_paced(
                addr,
                negotiator.as_ref(),
                &mut stream,
                self.read_timeout,
            )
            .await
            .is_err()
            {
                return Ok(ProtocolProbeOutcome::Inconclusive);
            }
        }

        let mut builder = ClientHelloBuilder::new(protocol);
        builder.add_ciphers(RAW_PROBE_CIPHERS);
        let sni_hostname = crate::utils::network::sni_hostname_for_target(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );
        let client_hello = match builder.build_with_defaults(sni_hostname.as_deref()) {
            Ok(hello) => hello,
            Err(_) => return Ok(ProtocolProbeOutcome::Inconclusive),
        };

        let probe = timeout(self.read_timeout, async {
            stream.write_all(&client_hello).await?;
            loop {
                let mut header = [0u8; 5];
                if let Err(error) = stream.read_exact(&mut header).await {
                    return reset_or_closed(error);
                }

                let Some(total_len) = crate::protocols::tls_record::total_len(&header) else {
                    return Ok::<Option<Vec<u8>>, std::io::Error>(None);
                };

                let mut resp = vec![0u8; total_len];
                resp[..TLS_RECORD_HEADER_SIZE].copy_from_slice(&header);
                if let Err(error) = stream.read_exact(&mut resp[TLS_RECORD_HEADER_SIZE..]).await {
                    return reset_or_closed(error);
                }
                // A warning alert (unrecognized_name for the SNI) may precede
                // the ServerHello without ending the handshake.
                if crate::protocols::tls_record::leading_warning_alert_len(&resp).is_none() {
                    return Ok::<Option<Vec<u8>>, std::io::Error>(Some(resp));
                }
            }
        })
        .await;
        Ok(classify_legacy_tls_probe_result(probe, protocol))
    }

    /// Probe TLS 1.2 with OpenSSL, falling back to a raw ClientHello offering
    /// legacy suites (see `RAW_PROBE_CIPHERS`) when OpenSSL's
    /// cipher list is refused. A raw ServerHello selecting TLS 1.2 upgrades the
    /// verdict and a raw probe that could not complete (connect failure, read
    /// timeout) makes it inconclusive, since OpenSSL's refusal may be its own
    /// local policy (a 1024-bit DH group); a raw refusal keeps `NotSupported`.
    pub(super) async fn test_tls12_on_ip(
        &self,
        addr: std::net::SocketAddr,
    ) -> Result<ProtocolProbeOutcome> {
        let outcome = self.test_tls12_with_openssl_on_ip(addr).await?;
        if outcome != ProtocolProbeOutcome::NotSupported {
            return Ok(outcome);
        }

        let fallback = self
            .test_tls_legacy_raw_on_ip(Protocol::TLS12, addr)
            .await?;
        if fallback == ProtocolProbeOutcome::Supported {
            #[rustfmt::skip]
            tracing::debug!(event_name = "protocol.probe.tls12_legacy_cipher_fallback", protocol = %Protocol::TLS12, outcome = "supported", "TLS 1.2 accepted only with suites outside the OpenSSL default list");
            return Ok(ProtocolProbeOutcome::Supported);
        }
        if fallback == ProtocolProbeOutcome::Inconclusive {
            #[rustfmt::skip]
            tracing::warn!(event_name = "protocol.probe.tls12_legacy_cipher_fallback", protocol = %Protocol::TLS12, outcome = "inconclusive", "TLS 1.2 refused OpenSSL's cipher list and the legacy-suite probe could not complete");
            return Ok(ProtocolProbeOutcome::Inconclusive);
        }
        Ok(ProtocolProbeOutcome::NotSupported)
    }

    /// A reset of OpenSSL's TLS 1.2 hello stays inconclusive unless the
    /// backend throttles.
    pub(super) async fn test_tls12_with_openssl_on_ip(
        &self,
        addr: std::net::SocketAddr,
    ) -> Result<ProtocolProbeOutcome> {
        settle_resets(addr, ProtocolProbeOutcome::Inconclusive, || {
            self.tls12_openssl_probe(addr)
        })
        .await
    }

    async fn tls12_openssl_probe(
        &self,
        addr: std::net::SocketAddr,
    ) -> Result<ProtocolProbeOutcome> {
        use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};

        let mut stream = match crate::utils::network::connect_with_timeout(
            addr,
            self.connect_timeout,
            self.retry_config.as_ref(),
        )
        .await
        {
            Ok(s) => s,
            Err(_) => return Ok(ProtocolProbeOutcome::Inconclusive),
        };

        if let Some(starttls_proto) = self.starttls_protocol {
            let negotiator = crate::starttls::protocols::get_negotiator(
                starttls_proto,
                self.starttls_negotiation_hostname(),
                self.starttls_server_mode,
            );
            if crate::starttls::protocols::negotiate_starttls_paced(
                addr,
                negotiator.as_ref(),
                &mut stream,
                self.read_timeout,
            )
            .await
            .is_err()
            {
                return Ok(ProtocolProbeOutcome::Inconclusive);
            }
        }

        let socket_timeout = std::time::Duration::from_secs(self.read_timeout.as_secs().max(10));
        let std_stream = crate::utils::network::into_blocking_std_stream(stream, socket_timeout)?;

        let enable_bugs_mode = self.enable_bugs_mode;
        let (sni_host, use_sni) = crate::utils::network::openssl_hostname_and_sni(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );
        let task = crate::utils::task::spawn_blocking_with_current_span(
            move || -> Result<ProtocolProbeOutcome> {
                let mut builder = SslConnector::builder(SslMethod::tls())?;
                builder.set_verify(SslVerifyMode::NONE);
                // Protocol support does not depend on the suite: a server offering
                // only legacy suites or a 1024-bit DH group still speaks TLS 1.2.
                crate::utils::legacy_openssl::accept_legacy_servers(&mut builder)?;
                builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
                builder.set_max_proto_version(Some(SslVersion::TLS1_2))?;

                if enable_bugs_mode {
                    use openssl::ssl::SslOptions;
                    builder.set_options(SslOptions::ALL);
                }

                let connector = builder.build();

                match connector
                    .configure()?
                    .use_server_name_indication(use_sni)
                    .connect(&sni_host, std_stream)
                {
                    Ok(_) => Ok(ProtocolProbeOutcome::Supported),
                    Err(error) => Ok(openssl_tls12::classify_handshake_error(&error)),
                }
            },
        );
        crate::utils::task::await_blocking_task(task, "TLS 1.2 probe task failed").await
    }

    /// A reset of the TLS 1.3 hello stays inconclusive unless the backend
    /// throttles.
    pub(super) async fn test_tls13_on_ip(
        &self,
        addr: std::net::SocketAddr,
    ) -> Result<ProtocolProbeOutcome> {
        settle_resets(addr, ProtocolProbeOutcome::Inconclusive, || {
            self.tls13_probe(addr)
        })
        .await
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    async fn tls13_probe(&self, addr: std::net::SocketAddr) -> Result<ProtocolProbeOutcome> {
        let Some(stream) = self.connect_tls_transport(addr).await else {
            return Ok(ProtocolProbeOutcome::Inconclusive);
        };
        let connector = tls13::connector(self.mtls_config.as_ref())?;
        let domain = crate::utils::network::server_name_for_hostname(self.tls_server_name())?;

        match timeout(self.read_timeout, connector.connect(domain, stream)).await {
            Ok(Ok(tls_stream)) => {
                let negotiated = tls_stream.get_ref().1.protocol_version();
                Ok(tls13::classify_negotiated_version(negotiated))
            }
            Ok(Err(error)) => Ok(tls13::classify_handshake_error(&error)),
            Err(_) => Ok(ProtocolProbeOutcome::Inconclusive),
        }
    }

    /// Name the ClientHello carries in SNI: `--sni-name` or the target host.
    pub(super) fn tls_server_name(&self) -> &str {
        self.sni_hostname.as_ref().unwrap_or(&self.target.hostname)
    }

    /// TCP connection to `addr`, upgraded with STARTTLS when configured, ready
    /// for a TLS handshake; `None` when connecting or STARTTLS failed.
    pub(super) async fn connect_tls_transport(
        &self,
        addr: std::net::SocketAddr,
    ) -> Option<tokio::net::TcpStream> {
        let mut stream = match crate::utils::network::connect_with_timeout(
            addr,
            self.connect_timeout,
            self.retry_config.as_ref(),
        )
        .await
        {
            Ok(stream) => stream,
            Err(error) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "protocol.tls_transport.connect_failed", error_code = error.observability_code(), "TLS probe connection failed");
                return None;
            }
        };

        if let Some(starttls_proto) = self.starttls_protocol {
            let negotiator = crate::starttls::protocols::get_negotiator(
                starttls_proto,
                self.starttls_negotiation_hostname(),
                self.starttls_server_mode,
            );
            if let Err(error) = crate::starttls::protocols::negotiate_starttls_paced(
                addr,
                negotiator.as_ref(),
                &mut stream,
                self.read_timeout,
            )
            .await
            {
                #[rustfmt::skip]
                tracing::debug!(event_name = "protocol.tls_transport.starttls_failed", error_code = error.observability_code(), "STARTTLS negotiation for TLS probe failed");
                return None;
            }
        }
        Some(stream)
    }

    pub(super) async fn test_quic_on_ip(
        &self,
        addr: std::net::SocketAddr,
    ) -> Result<ProtocolProbeOutcome> {
        self.test_quic_on_ip_with_socket(addr, UdpSocket::bind)
            .await
    }

    async fn test_quic_on_ip_with_socket<S, F, Fut>(
        &self,
        addr: std::net::SocketAddr,
        bind: F,
    ) -> Result<ProtocolProbeOutcome>
    where
        S: QuicProbeSocket,
        F: FnOnce(std::net::SocketAddr) -> Fut + Send,
        Fut: Future<Output = std::io::Result<S>> + Send,
    {
        let bind_addr = if addr.is_ipv6() {
            std::net::SocketAddr::from(([0u16; 8], 0))
        } else {
            std::net::SocketAddr::from(([0, 0, 0, 0], 0))
        };
        let socket = match bind(bind_addr).await {
            Ok(socket) => socket,
            Err(_) => return Ok(ProtocolProbeOutcome::Inconclusive),
        };
        if socket.connect(addr).await.is_err() {
            return Ok(ProtocolProbeOutcome::Inconclusive);
        }

        // A version-zero long-header packet is the standard QUIC discovery
        // probe: a QUIC listener answers with a Version Negotiation packet.
        // It does not complete a handshake or send application data.
        let packet = quic_version_probe();
        if socket.send(&packet).await.is_err() {
            return Ok(ProtocolProbeOutcome::Inconclusive);
        }

        let mut response = [0u8; 2048];
        match timeout(self.read_timeout, socket.recv(&mut response)).await {
            Ok(Ok(length)) => classify_quic_response(&response[..length]),
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                Ok(ProtocolProbeOutcome::NotSupported)
            }
            Ok(Err(_)) | Err(_) => Ok(ProtocolProbeOutcome::Inconclusive),
        }
    }
}

/// QUIC version 1 (RFC 9000).
const QUIC_V1: [u8; 4] = 0x0000_0001_u32.to_be_bytes();
/// QUIC version 2 is 0x6b3343cf (RFC 9369 §3.1), not 0x00000002.
const QUIC_V2: [u8; 4] = 0x6b33_43cf_u32.to_be_bytes();

/// Size every QUIC client datagram that can open a connection must reach
/// (RFC 9000 §14.1); servers drop smaller ones without answering.
const QUIC_MIN_INITIAL_DATAGRAM: usize = 1200;

fn quic_version_probe() -> [u8; QUIC_MIN_INITIAL_DATAGRAM] {
    // Long header (0xc0) carrying the reserved, never-supported version
    // 0x1a2a3a4a (RFC 9000 §15) with 8-byte destination and source IDs.
    // Version 0 is the Version Negotiation marker itself, so real servers
    // ignore it; an unknown version padded to the minimum Initial size is
    // what makes a server answer with Version Negotiation (RFC 9000 §6.1).
    const HEADER: [u8; 22] = [
        0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 8, 0x99,
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    ];
    let mut packet = [0u8; QUIC_MIN_INITIAL_DATAGRAM];
    packet[..HEADER.len()].copy_from_slice(&HEADER);
    packet
}

fn classify_quic_response(response: &[u8]) -> Result<ProtocolProbeOutcome> {
    if response.len() < 7 || response[0] & 0x80 == 0 {
        return Ok(ProtocolProbeOutcome::Inconclusive);
    }
    let version = u32::from_be_bytes([response[1], response[2], response[3], response[4]]);
    // A reserved 0x?a?a?a?a version (RFC 9000 §15) is never spoken, so a
    // reply carrying one, such as the probe reflected by a UDP echo service,
    // says nothing about QUIC.
    if version & 0x0f0f_0f0f == 0x0a0a_0a0a {
        return Ok(ProtocolProbeOutcome::Inconclusive);
    }
    if version != 0 {
        return Ok(ProtocolProbeOutcome::Supported);
    }

    let dcid_len = usize::from(response[5]);
    let scid_len_offset = 6usize.saturating_add(dcid_len);
    let Some(&scid_len) = response.get(scid_len_offset) else {
        return Ok(ProtocolProbeOutcome::Inconclusive);
    };
    let versions_offset = scid_len_offset
        .saturating_add(1)
        .saturating_add(usize::from(scid_len));
    if versions_offset > response.len() {
        return Ok(ProtocolProbeOutcome::Inconclusive);
    }
    let versions = &response[versions_offset..];
    let (versions, _) = versions.as_chunks::<4>();
    if versions
        .iter()
        .any(|item| *item == QUIC_V1 || *item == QUIC_V2)
    {
        Ok(ProtocolProbeOutcome::Supported)
    } else {
        Ok(ProtocolProbeOutcome::Inconclusive)
    }
}

/// Run a protocol probe of `addr` and, while the backend throttles (a reset
/// is then no answer, see `crate::utils::backend_pacer`), run it again. A
/// reset the server keeps is read as `answer`; one a throttling backend
/// keeps after the probe's runs is its limiter's, so the probe has no
/// verdict.
async fn settle_resets<Fut>(
    addr: std::net::SocketAddr,
    answer: ProtocolProbeOutcome,
    probe: impl FnMut() -> Fut,
) -> Result<ProtocolProbeOutcome>
where
    Fut: Future<Output = Result<ProtocolProbeOutcome>>,
{
    let outcome = crate::utils::backend_pacer::retry_resets(addr, probe_run, probe).await?;
    Ok(match outcome {
        ProtocolProbeOutcome::Reset if crate::utils::backend_pacer::resets_throttled(addr) => {
            #[rustfmt::skip]
            tracing::debug!(event_name = "protocol_probe.reset_throttled", outcome = "inconclusive", "Protocol probe still reset by a throttling server; no verdict");
            ProtocolProbeOutcome::Inconclusive
        }
        ProtocolProbeOutcome::Reset => answer,
        outcome => outcome,
    })
}

fn probe_run(outcome: &Result<ProtocolProbeOutcome>) -> crate::utils::backend_pacer::ProbeRun {
    use crate::utils::backend_pacer::ProbeRun;
    match outcome {
        Ok(ProtocolProbeOutcome::Reset) => ProbeRun::Reset,
        Ok(ProtocolProbeOutcome::Supported | ProtocolProbeOutcome::NotSupported) => {
            ProbeRun::Answered
        }
        Ok(ProtocolProbeOutcome::Inconclusive) | Err(_) => ProbeRun::Failed,
    }
}

/// A read of the legacy probe's reply that failed: a reset is returned as
/// such, a close (or any other failure) as no reply.
pub(super) fn reset_or_closed(error: std::io::Error) -> std::io::Result<Option<Vec<u8>>> {
    if is_handshake_refusal(&error) {
        Err(error)
    } else {
        Ok(None)
    }
}

/// Whether an I/O error while exchanging the ClientHello means the server
/// actively refused the handshake (reset/aborted the connection) rather than a
/// local or ambiguous transport failure. A refusal on a successfully-connected
/// socket is a version rejection (`NotSupported`); everything else stays
/// `Inconclusive`.
fn is_handshake_refusal(error: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        error.kind(),
        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe
    )
}

fn classify_legacy_tls_probe_result(
    probe: std::result::Result<
        std::result::Result<Option<Vec<u8>>, std::io::Error>,
        tokio::time::error::Elapsed,
    >,
    protocol: Protocol,
) -> ProtocolProbeOutcome {
    match probe {
        // Server answered: classify the ServerHello/alert by wire bytes.
        Ok(Ok(Some(response))) => legacy_tls::classify_response(&response, protocol),
        // TCP connected and the ClientHello was sent, but the server closed
        // (clean EOF) or reset the connection without any TLS response.
        // Accepting the connection and then refusing the handshake for a
        // specific version is how many stacks reject an unsupported version,
        // so this is NotSupported — and a server that *did* support the
        // version would answer with a ServerHello, so a close/reset can
        // never mask real support.
        Ok(Ok(None)) => ProtocolProbeOutcome::NotSupported,
        Ok(Err(error)) if is_handshake_refusal(&error) => ProtocolProbeOutcome::Reset,
        // Write failure or read timeout: genuinely ambiguous transport state.
        _ => ProtocolProbeOutcome::Inconclusive,
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod legacy_probe_tests {
    use super::*;
    use crate::constants::{
        BUFFER_SIZE_MAX_TLS_RECORD, CONTENT_TYPE_ALERT, CONTENT_TYPE_HANDSHAKE,
        HANDSHAKE_TYPE_SERVER_HELLO, TLS_RECORD_HEADER_SIZE,
    };
    use crate::utils::mtls::MtlsConfig;
    use crate::utils::network::Target;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn test_tls_record_total_len_accepts_full_fragment_with_header() {
        let record_len = BUFFER_SIZE_MAX_TLS_RECORD as u16;
        let header = [
            CONTENT_TYPE_HANDSHAKE,
            0x03,
            0x03,
            (record_len >> 8) as u8,
            record_len as u8,
        ];

        assert_eq!(
            crate::protocols::tls_record::total_len(&header),
            Some(TLS_RECORD_HEADER_SIZE + BUFFER_SIZE_MAX_TLS_RECORD)
        );
    }

    /// Build a minimal ServerHello record advertising `version` in the legacy
    /// version field (no supported_versions extension, so the parser reports the
    /// legacy version as negotiated).
    fn server_hello_record(version: u16) -> Vec<u8> {
        let mut hello = Vec::new();
        hello.push(HANDSHAKE_TYPE_SERVER_HELLO);
        hello.extend_from_slice(&[0x00, 0x00, 0x00]); // handshake length (filled below)
        hello.extend_from_slice(&version.to_be_bytes());
        hello.extend_from_slice(&[0u8; 32]); // random
        hello.push(0x00); // session_id length
        hello.extend_from_slice(&[0xc0, 0x13]); // cipher suite
        hello.push(0x00); // compression
        let body_len = hello.len() - 4;
        hello
            .get_mut(1..4)
            .expect("test ServerHello should contain handshake length placeholder")
            .copy_from_slice(&[
                ((body_len >> 16) & 0xff) as u8,
                ((body_len >> 8) & 0xff) as u8,
                (body_len & 0xff) as u8,
            ]);

        let mut record = vec![CONTENT_TYPE_HANDSHAKE, 0x03, 0x01];
        record.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        record.extend_from_slice(&hello);
        record
    }

    fn example_target_for_addr(addr: SocketAddr) -> Target {
        Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("target should build")
    }

    fn short_timeout_tester(addr: SocketAddr) -> ProtocolTester {
        ProtocolTester::new(example_target_for_addr(addr))
            .with_connect_timeout(Duration::from_millis(100))
            .with_read_timeout(Duration::from_millis(100))
    }

    async fn spawn_probe_response_server(response: Vec<u8>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                crate::utils::test_support::read_tls_record(&mut socket).await;
                socket.write_all(&response).await.expect("write response");
                crate::utils::test_support::finish_reply(&mut socket).await;
            }
        });

        addr
    }

    async fn spawn_fragmented_probe_response_server(response: Vec<u8>, split: usize) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = vec![0u8; 64];
                let _ = socket.read(&mut buffer).await.unwrap();
                socket
                    .write_all(&response[..split])
                    .await
                    .expect("write first fragment");
                socket.flush().await.expect("flush first fragment");
                tokio::time::sleep(Duration::from_millis(20)).await;
                socket
                    .write_all(&response[split..])
                    .await
                    .expect("write second fragment");
                socket.flush().await.expect("flush second fragment");
            }
        });

        addr
    }

    async fn spawn_closed_starttls_server(connections: usize) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("STARTTLS fixture should bind");
        let addr = listener
            .local_addr()
            .expect("STARTTLS fixture should have an address");

        tokio::spawn(async move {
            for _ in 0..connections {
                if let Ok((stream, _)) = listener.accept().await {
                    drop(stream);
                }
            }
        });

        addr
    }

    async fn spawn_ready_starttls_server(
        connections: usize,
    ) -> (SocketAddr, tokio::task::JoinHandle<usize>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("STARTTLS fixture should bind");
        let addr = listener
            .local_addr()
            .expect("STARTTLS fixture should have an address");

        let server = tokio::spawn(async move {
            let mut client_hellos = 0;
            for _ in 0..connections {
                let Ok((mut stream, _)) = listener.accept().await else {
                    continue;
                };
                stream.write_all(b"220 localhost ESMTP\r\n").await.unwrap();
                let mut command = [0; 19];
                stream.read_exact(&mut command).await.unwrap();
                assert_eq!(&command, b"EHLO example.test\r\n");
                stream
                    .write_all(b"250-localhost\r\n250-STARTTLS\r\n250 OK\r\n")
                    .await
                    .unwrap();
                let mut command = [0; 10];
                stream.read_exact(&mut command).await.unwrap();
                assert_eq!(&command, b"STARTTLS\r\n");
                stream
                    .write_all(b"220 Ready to start TLS\r\n")
                    .await
                    .unwrap();
                let mut command = [0; 64];
                if stream.read(&mut command).await.unwrap_or_default() > 0 {
                    client_hellos += 1;
                }
            }
            client_hellos
        });

        (addr, server)
    }

    #[tokio::test]
    async fn protocol_probes_report_starttls_negotiation_failures_as_inconclusive() {
        let addr = spawn_closed_starttls_server(4).await;
        let tester =
            short_timeout_tester(addr).with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP));

        assert_eq!(
            tester
                .test_sslv2_on_ip(addr)
                .await
                .expect("SSLv2 probe should classify failed STARTTLS negotiation"),
            ProtocolProbeOutcome::Inconclusive
        );
        assert_eq!(
            tester
                .test_tls_legacy_raw_on_ip(Protocol::TLS10, addr)
                .await
                .expect("legacy TLS probe should classify failed STARTTLS negotiation"),
            ProtocolProbeOutcome::Inconclusive
        );
        assert_eq!(
            tester
                .test_tls12_with_openssl_on_ip(addr)
                .await
                .expect("TLS 1.2 probe should classify failed STARTTLS negotiation"),
            ProtocolProbeOutcome::Inconclusive
        );
        assert_eq!(
            tester
                .test_tls13_on_ip(addr)
                .await
                .expect("TLS 1.3 probe should classify failed STARTTLS negotiation"),
            ProtocolProbeOutcome::Inconclusive
        );
    }

    #[tokio::test]
    async fn protocol_probes_send_client_hellos_after_starttls_succeeds() {
        let (addr, server) = spawn_ready_starttls_server(4).await;
        let tester =
            short_timeout_tester(addr).with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP));

        let _ = tester.test_sslv2_on_ip(addr).await;
        let _ = tester
            .test_tls_legacy_raw_on_ip(Protocol::TLS10, addr)
            .await;
        let _ = tester.test_tls12_with_openssl_on_ip(addr).await;
        let _ = tester.test_tls13_on_ip(addr).await;

        assert_eq!(server.await.expect("fixture task should finish"), 4);
    }

    #[tokio::test]
    async fn test_protocol_rejects_targets_without_socket_addresses() {
        let tester = ProtocolTester::new(Target {
            hostname: "example.test".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        });

        assert!(matches!(
            tester.test_protocol(Protocol::TLS12).await,
            Err(crate::TlsError::NoSocketAddresses)
        ));
    }

    fn probed(protocol: Protocol, supported: bool, inconclusive: bool) -> ProtocolTestResult {
        ProtocolTestResult {
            protocol,
            supported,
            inconclusive,
            preferred: false,
            ciphers_count: 0,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        }
    }

    fn preferred_after_marking(mut results: Vec<ProtocolTestResult>) -> Vec<Protocol> {
        mark_preferred_protocol(&mut results);
        results
            .into_iter()
            .filter(|result| result.preferred)
            .map(|result| result.protocol)
            .collect()
    }

    #[test]
    fn preferred_protocol_is_the_highest_supported_version() {
        // Regression: `preferred` was never set, so every JSON protocol row
        // and every stored scan said `"preferred": false`.
        let results = vec![
            probed(Protocol::SSLv3, false, false),
            probed(Protocol::TLS10, true, false),
            probed(Protocol::TLS12, true, false),
            probed(Protocol::TLS13, false, false),
            probed(Protocol::TLS11, true, false),
            probed(Protocol::QUIC, true, false),
        ];
        assert_eq!(preferred_after_marking(results), [Protocol::TLS12]);
    }

    #[test]
    fn preferred_protocol_is_unknown_above_an_untested_or_inconclusive_version() {
        let inconclusive_tls13 = vec![
            probed(Protocol::TLS13, false, true),
            probed(Protocol::TLS12, true, false),
        ];
        assert!(preferred_after_marking(inconclusive_tls13).is_empty());

        let tls12_only_filter = vec![probed(Protocol::TLS12, true, false)];
        assert!(preferred_after_marking(tls12_only_filter).is_empty());

        let nothing_supported = vec![
            probed(Protocol::TLS13, false, false),
            probed(Protocol::TLS12, false, false),
            probed(Protocol::TLS11, false, false),
            probed(Protocol::TLS10, false, false),
            probed(Protocol::SSLv3, false, false),
            probed(Protocol::SSLv2, false, false),
        ];
        assert!(preferred_after_marking(nothing_supported).is_empty());
    }

    #[tokio::test]
    async fn test_all_protocols_preserves_failed_probe_as_inconclusive() {
        let tester = ProtocolTester::new(Target {
            hostname: "example.test".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        })
        .with_protocol_filter(Some(vec![Protocol::TLS12]));

        let results = tester
            .test_all_protocols()
            .await
            .expect("one failed protocol probe should not abort enumeration");

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].protocol, Protocol::TLS12);
        assert!(!results[0].supported);
        assert!(results[0].inconclusive);
        assert_eq!(results[0].ciphers_count, 0);
        assert_eq!(results[0].handshake_time_ms, None);
    }

    #[test]
    fn test_quic_probe_is_padded_unknown_version_initial() {
        // Real QUIC servers (google.com, cloudflare.com) ignore version-0
        // and sub-1200-byte datagrams; the probe must be neither.
        let packet = quic_version_probe();
        assert_eq!(packet.len(), 1200);
        assert_eq!(packet[0] & 0xc0, 0xc0);
        let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
        assert_eq!(version, 0x1a2a_3a4a);
        assert_eq!(version & 0x0f0f_0f0f, 0x0a0a_0a0a);
    }

    #[tokio::test]
    async fn test_quic_probe_classifies_loopback_version_negotiation() {
        let responder = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("QUIC test responder should bind");
        let addr = responder
            .local_addr()
            .expect("QUIC test responder should have an address");
        let server = tokio::spawn(async move {
            let mut probe = [0u8; 2048];
            let (length, peer) = responder
                .recv_from(&mut probe)
                .await
                .expect("QUIC probe should arrive");
            assert_eq!(&probe[..length], &quic_version_probe());
            responder
                .send_to(&[0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], peer)
                .await
                .expect("version negotiation response should send");
        });
        let tester = short_timeout_tester(addr);

        assert_eq!(
            tester
                .test_quic_on_ip(addr)
                .await
                .expect("loopback QUIC response should be classified"),
            ProtocolProbeOutcome::Supported
        );
        server.await.expect("QUIC responder should finish");
    }

    #[tokio::test]
    async fn test_quic_probe_uses_ipv6_socket_for_ipv6_target() {
        let Ok(responder) = UdpSocket::bind("[::1]:0").await else {
            let addr = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 0);
            assert_eq!(
                short_timeout_tester(addr)
                    .test_quic_on_ip(addr)
                    .await
                    .expect("unavailable IPv6 should remain inconclusive"),
                ProtocolProbeOutcome::Inconclusive
            );
            return;
        };
        let addr = responder
            .local_addr()
            .expect("IPv6 QUIC responder should have an address");
        let server = tokio::spawn(async move {
            let mut probe = [0u8; 2048];
            let (length, peer) = responder
                .recv_from(&mut probe)
                .await
                .expect("IPv6 QUIC probe should arrive");
            assert_eq!(&probe[..length], &quic_version_probe());
            responder
                .send_to(&[0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], peer)
                .await
                .expect("IPv6 version negotiation response should send");
        });

        assert_eq!(
            short_timeout_tester(addr)
                .test_quic_on_ip(addr)
                .await
                .expect("IPv6 QUIC response should be classified"),
            ProtocolProbeOutcome::Supported
        );
        server.await.expect("IPv6 QUIC responder should finish");
    }

    #[test]
    fn test_legacy_serverhello_matching_version_is_supported() {
        let record = server_hello_record(0x0301);
        assert_eq!(
            legacy_tls::classify_response(&record, Protocol::TLS10),
            ProtocolProbeOutcome::Supported
        );
    }

    #[test]
    fn test_legacy_alert_is_not_supported() {
        let alert = vec![CONTENT_TYPE_ALERT, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46];
        assert_eq!(
            legacy_tls::classify_response(&alert, Protocol::TLS10),
            ProtocolProbeOutcome::NotSupported
        );
    }

    #[test]
    fn test_legacy_truncated_alert_is_inconclusive() {
        let alert = vec![CONTENT_TYPE_ALERT, 0x03, 0x01, 0x00, 0x02, 0x02];
        assert_eq!(
            legacy_tls::classify_response(&alert, Protocol::TLS10),
            ProtocolProbeOutcome::Inconclusive
        );
    }

    #[test]
    fn test_legacy_malformed_alert_length_is_inconclusive() {
        let alert = vec![CONTENT_TYPE_ALERT, 0x03, 0x01, 0x00, 0x03, 0x02, 0x46];
        assert_eq!(
            legacy_tls::classify_response(&alert, Protocol::TLS10),
            ProtocolProbeOutcome::Inconclusive
        );
    }

    #[test]
    fn test_legacy_alert_with_trailing_bytes_is_inconclusive() {
        let alert = vec![CONTENT_TYPE_ALERT, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46, 0x00];
        assert_eq!(
            legacy_tls::classify_response(&alert, Protocol::TLS10),
            ProtocolProbeOutcome::Inconclusive
        );
    }

    #[test]
    fn test_legacy_downgraded_serverhello_is_not_supported() {
        let record = server_hello_record(0x0300);
        assert_eq!(
            legacy_tls::classify_response(&record, Protocol::TLS10),
            ProtocolProbeOutcome::NotSupported
        );
    }

    #[test]
    fn test_legacy_empty_response_is_inconclusive() {
        assert_eq!(
            legacy_tls::classify_response(&[], Protocol::TLS10),
            ProtocolProbeOutcome::Inconclusive
        );
    }

    #[test]
    fn quic_reflected_probe_is_not_quic_support() {
        // Regression: a UDP echo service returned the probe itself, whose
        // non-zero reserved version was read as a QUIC answer.
        let probe = quic_version_probe();
        assert_eq!(
            classify_quic_response(&probe).expect("reflected probe should classify"),
            ProtocolProbeOutcome::Inconclusive
        );
    }

    #[test]
    fn quic_version_negotiation_response_proves_listener_support() {
        let response = [
            0xc0, 0x00, 0x00, 0x00, 0x00, 1, 0xaa, 1, 0xbb, 0x00, 0x00, 0x00, 0x01,
        ];
        assert_eq!(
            classify_quic_response(&response).expect("response should parse"),
            ProtocolProbeOutcome::Supported
        );
    }

    /// Scripted behaviour for one QUIC probe socket.
    #[derive(Clone, Copy)]
    enum QuicScript {
        BindFails,
        ConnectFails,
        SendFails,
        Replies(&'static [u8]),
        RecvFails(std::io::ErrorKind),
        Silent,
    }

    struct ScriptedQuicSocket(QuicScript);

    #[async_trait::async_trait]
    impl QuicProbeSocket for ScriptedQuicSocket {
        async fn connect(&self, _addr: SocketAddr) -> std::io::Result<()> {
            match self.0 {
                QuicScript::ConnectFails => Err(std::io::Error::other("fixture connect failure")),
                _ => Ok(()),
            }
        }

        async fn send(&self, packet: &[u8]) -> std::io::Result<usize> {
            match self.0 {
                QuicScript::SendFails => Err(std::io::Error::other("fixture send failure")),
                _ => Ok(packet.len()),
            }
        }

        async fn recv(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
            match self.0 {
                QuicScript::Replies(response) => {
                    buffer[..response.len()].copy_from_slice(response);
                    Ok(response.len())
                }
                QuicScript::RecvFails(kind) => Err(std::io::Error::from(kind)),
                QuicScript::Silent => std::future::pending().await,
                _ => Err(std::io::Error::other("unexpected receive")),
            }
        }
    }

    /// Every scenario uses this one binder so the probe loop is exercised
    /// through a single instantiation.
    fn scripted_quic_bind(
        script: QuicScript,
    ) -> impl FnOnce(SocketAddr) -> std::future::Ready<std::io::Result<ScriptedQuicSocket>> + Send
    {
        move |_| {
            std::future::ready(match script {
                QuicScript::BindFails => Err(std::io::Error::other("fixture bind failure")),
                script => Ok(ScriptedQuicSocket(script)),
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn quic_probe_classifies_every_socket_outcome() {
        let ipv4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
        let ipv6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 443));
        let tester = ProtocolTester::new(example_target_for_addr(ipv4));
        let cases = [
            (
                ipv4,
                QuicScript::BindFails,
                ProtocolProbeOutcome::Inconclusive,
            ),
            (
                ipv6,
                QuicScript::ConnectFails,
                ProtocolProbeOutcome::Inconclusive,
            ),
            (
                ipv4,
                QuicScript::SendFails,
                ProtocolProbeOutcome::Inconclusive,
            ),
            (
                ipv4,
                QuicScript::Replies(&[0xc0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00]),
                ProtocolProbeOutcome::Supported,
            ),
            (
                ipv4,
                QuicScript::RecvFails(std::io::ErrorKind::ConnectionRefused),
                ProtocolProbeOutcome::NotSupported,
            ),
            (
                ipv4,
                QuicScript::RecvFails(std::io::ErrorKind::PermissionDenied),
                ProtocolProbeOutcome::Inconclusive,
            ),
            (ipv4, QuicScript::Silent, ProtocolProbeOutcome::Inconclusive),
        ];

        for (addr, script, expected) in cases {
            let outcome = tester
                .test_quic_on_ip_with_socket(addr, scripted_quic_bind(script))
                .await
                .expect("QUIC probe outcomes are classified, not errors");
            assert_eq!(outcome, expected);
        }
    }

    #[tokio::test]
    async fn quic_probe_detects_loopback_version_negotiation() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("test UDP socket should bind");
        let addr = socket
            .local_addr()
            .expect("test UDP socket should have an address");
        let server = tokio::spawn(async move {
            let mut request = [0; 2048];
            let (length, peer) = socket
                .recv_from(&mut request)
                .await
                .expect("QUIC discovery packet should arrive");
            assert_eq!(request[..length], quic_version_probe());
            socket
                .send_to(&[0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], peer)
                .await
                .expect("version-negotiation response should be sent");
        });
        let tester = ProtocolTester::new(example_target_for_addr(addr))
            .with_read_timeout(Duration::from_secs(1));

        assert_eq!(
            tester
                .test_quic_on_ip(addr)
                .await
                .expect("loopback QUIC response should be classified"),
            ProtocolProbeOutcome::Supported
        );
        server.await.expect("mock QUIC server should finish");
    }

    #[tokio::test]
    async fn quic_probe_is_inconclusive_when_server_does_not_respond() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("test UDP socket should bind");
        let addr = socket
            .local_addr()
            .expect("test UDP socket should have an address");
        let server = tokio::spawn(async move {
            // Room for the whole datagram: Winsock fails a short read of
            // one with WSAEMSGSIZE where other kernels truncate it.
            let mut request = [0; 2048];
            socket
                .recv_from(&mut request)
                .await
                .expect("QUIC discovery packet should arrive");
            tokio::time::sleep(Duration::from_millis(100)).await;
        });
        let tester = ProtocolTester::new(example_target_for_addr(addr))
            .with_read_timeout(Duration::from_millis(20));

        assert_eq!(
            tester
                .test_quic_on_ip(addr)
                .await
                .expect("missing QUIC response should be inconclusive"),
            ProtocolProbeOutcome::Inconclusive
        );
        server.await.expect("mock QUIC server should finish");
    }

    #[test]
    fn quic_malformed_response_is_inconclusive() {
        assert_eq!(
            classify_quic_response(&[0xc0, 0, 0, 0, 0, 8]).expect("response should classify"),
            ProtocolProbeOutcome::Inconclusive
        );
    }

    #[test]
    fn quic_classifier_handles_unlisted_versions_and_truncated_ids() {
        assert_eq!(
            classify_quic_response(&[0xc0, 0, 0, 0, 1, 0, 0]).expect("response should classify"),
            ProtocolProbeOutcome::Supported
        );
        assert_eq!(
            classify_quic_response(&[0xc0, 0, 0, 0, 0, 2, 0])
                .expect("truncated destination ID should classify"),
            ProtocolProbeOutcome::Inconclusive
        );
        assert_eq!(
            classify_quic_response(&[0xc0, 0, 0, 0, 0, 0, 8])
                .expect("truncated source ID should classify"),
            ProtocolProbeOutcome::Inconclusive
        );
        assert_eq!(
            classify_quic_response(&[0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3])
                .expect("unsupported version list should classify"),
            ProtocolProbeOutcome::Inconclusive
        );
        // RFC 9369: a server offering only QUIC v2 lists 0x6b3343cf; the
        // never-assigned 0x00000002 says nothing about QUIC.
        assert_eq!(
            classify_quic_response(&[0xc0, 0, 0, 0, 0, 0, 0, 0x6b, 0x33, 0x43, 0xcf])
                .expect("QUIC v2 version list should classify"),
            ProtocolProbeOutcome::Supported
        );
        assert_eq!(
            classify_quic_response(&[0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])
                .expect("unassigned version 2 should classify"),
            ProtocolProbeOutcome::Inconclusive
        );
    }

    #[cfg_attr(windows, ignore = "TCP reset semantics differ on Windows")]
    #[tokio::test]
    async fn test_tls_legacy_raw_probe_handles_fragmented_server_hello() {
        let addr = spawn_fragmented_probe_response_server(server_hello_record(0x0301), 6).await;

        let tester = ProtocolTester::new(example_target_for_addr(addr))
            .with_connect_timeout(Duration::from_millis(100))
            .with_read_timeout(Duration::from_secs(1));

        let outcome = tester
            .test_tls_legacy_raw_on_ip(Protocol::TLS10, addr)
            .await
            .expect("fragmented ServerHello should be classified");

        assert_eq!(outcome, ProtocolProbeOutcome::Supported);
    }

    /// Answers each accepted connection, in order, with the given TLS record
    /// after reading the full ClientHello record.
    async fn spawn_sequenced_response_server(responses: Vec<Vec<u8>>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        tokio::spawn(async move {
            for response in responses {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut header = [0u8; 5];
                socket
                    .read_exact(&mut header)
                    .await
                    .expect("fixture should read ClientHello header");
                let mut body = vec![0u8; usize::from(u16::from_be_bytes([header[3], header[4]]))];
                socket
                    .read_exact(&mut body)
                    .await
                    .expect("fixture should read ClientHello body");
                socket.write_all(&response).await.expect("write response");
                socket.flush().await.expect("flush response");
            }
        });

        addr
    }

    const HANDSHAKE_FAILURE_ALERT: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];

    #[tokio::test]
    async fn tls12_probe_falls_back_to_raw_legacy_ciphers_when_openssl_is_refused() {
        // An RC4-only TLS 1.2 server refuses OpenSSL's default cipher list but
        // accepts the raw probe that offers RC4 by wire ID.
        let addr = spawn_sequenced_response_server(vec![
            HANDSHAKE_FAILURE_ALERT.to_vec(),
            server_hello_record(0x0303),
        ])
        .await;
        let tester = ProtocolTester::new(example_target_for_addr(addr))
            .with_connect_timeout(Duration::from_secs(1))
            .with_read_timeout(Duration::from_secs(1));

        assert_eq!(
            tester
                .test_protocol_on_ip(Protocol::TLS12, addr)
                .await
                .expect("TLS 1.2 probe should classify"),
            ProtocolProbeOutcome::Supported
        );
    }

    #[tokio::test]
    async fn tls12_probe_completes_with_a_server_outside_both_cipher_lists() {
        // Anonymous DH AES-GCM is outside OpenSSL's default client list and the
        // raw fallback's suites: only the legacy-capable OpenSSL probe sees it.
        let acceptor = crate::vulnerabilities::test_support::legacy_cipher_acceptor(
            openssl::ssl::SslVersion::TLS1_2,
            "ADH-AES128-GCM-SHA256",
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for socket in listener.incoming().flatten() {
                drop(acceptor.accept(socket));
            }
        });

        assert_eq!(
            short_timeout_tester(addr)
                .test_tls12_on_ip(addr)
                .await
                .expect("TLS 1.2 probe should classify"),
            ProtocolProbeOutcome::Supported
        );
    }

    #[tokio::test]
    async fn tls12_probe_is_inconclusive_when_raw_fallback_cannot_connect() {
        // OpenSSL's cipher list is refused (as a 1024-bit DH group is by its
        // local policy), then the raw legacy-suite connection fails, as when
        // the server rate-limits: TLS 1.2 support is unknown, not absent.
        let addr = spawn_sequenced_response_server(vec![HANDSHAKE_FAILURE_ALERT.to_vec()]).await;
        let tester = ProtocolTester::new(example_target_for_addr(addr))
            .with_connect_timeout(Duration::from_secs(1))
            .with_read_timeout(Duration::from_secs(1));

        assert_eq!(
            tester
                .test_tls12_on_ip(addr)
                .await
                .expect("TLS 1.2 probe should classify"),
            ProtocolProbeOutcome::Inconclusive
        );
    }

    #[tokio::test]
    async fn tls12_probe_stays_not_supported_when_raw_fallback_is_refused() {
        let addr = spawn_sequenced_response_server(vec![
            HANDSHAKE_FAILURE_ALERT.to_vec(),
            HANDSHAKE_FAILURE_ALERT.to_vec(),
        ])
        .await;
        let tester = ProtocolTester::new(example_target_for_addr(addr))
            .with_connect_timeout(Duration::from_secs(1))
            .with_read_timeout(Duration::from_secs(1));

        assert_eq!(
            tester
                .test_tls12_on_ip(addr)
                .await
                .expect("TLS 1.2 probe should classify"),
            ProtocolProbeOutcome::NotSupported
        );
    }

    #[tokio::test]
    async fn tls12_probe_keeps_inconclusive_openssl_verdict_without_fallback() {
        let addr = spawn_probe_response_server(Vec::new()).await;

        assert_eq!(
            short_timeout_tester(addr)
                .test_tls12_on_ip(addr)
                .await
                .expect("TLS 1.2 probe should classify"),
            ProtocolProbeOutcome::Inconclusive
        );
    }

    #[tokio::test]
    async fn tls13_probe_maps_handshake_failure_alert_to_not_supported() {
        // A server without TLS 1.3 (and without a rustls-compatible TLS 1.2
        // suite) refuses the probe with a handshake_failure alert.
        let addr = spawn_sequenced_response_server(vec![HANDSHAKE_FAILURE_ALERT.to_vec()]).await;
        let tester = ProtocolTester::new(example_target_for_addr(addr))
            .with_connect_timeout(Duration::from_secs(1))
            .with_read_timeout(Duration::from_secs(1));

        assert_eq!(
            tester
                .test_tls13_on_ip(addr)
                .await
                .expect("TLS 1.3 probe should classify"),
            ProtocolProbeOutcome::NotSupported
        );
    }

    #[tokio::test]
    async fn legacy_raw_probe_detects_null_cipher_only_tls10_server() {
        // Emulates null.badssl.com on TLS 1.0: a ServerHello only when the
        // ECDHE-RSA-NULL-SHA suite is offered, a handshake_failure otherwise.
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept should succeed");
            let mut header = [0u8; 5];
            socket.read_exact(&mut header).await.expect("read header");
            let mut body = vec![0u8; usize::from(u16::from_be_bytes([header[3], header[4]]))];
            socket.read_exact(&mut body).await.expect("read body");
            // handshake header (4) + version (2) + random (32) + empty session id (1)
            let ciphers_len = usize::from(u16::from_be_bytes([body[39], body[40]]));
            let offers_null = body[41..41 + ciphers_len]
                .chunks(2)
                .any(|pair| pair == [0xc0, 0x10]);
            let response = if offers_null {
                server_hello_record(0x0301)
            } else {
                HANDSHAKE_FAILURE_ALERT.to_vec()
            };
            socket.write_all(&response).await.expect("write response");
        });

        assert_eq!(
            ProtocolTester::new(example_target_for_addr(addr))
                .with_connect_timeout(Duration::from_secs(1))
                .with_read_timeout(Duration::from_secs(1))
                .test_tls_legacy_raw_on_ip(Protocol::TLS10, addr)
                .await
                .expect("TLS 1.0 probe should classify"),
            ProtocolProbeOutcome::Supported
        );
    }

    #[test]
    fn raw_probe_ciphers_offer_legacy_null_and_anonymous_suites() {
        // RC4, 3DES, NULL, EXPORT and anonymous suites must be offered so
        // servers accepting only those classes (rc4/3des/null.badssl.com) are
        // not reported as lacking the protocol.
        for suite in [
            0x0005, 0xc011, 0x000a, 0x0001, 0xc010, 0x0003, 0x0034, 0xc018,
        ] {
            assert!(RAW_PROBE_CIPHERS.contains(&suite), "missing {suite:#06x}");
        }
        assert_eq!(feature_probe_ciphers()[0], 0xc030);
    }

    #[tokio::test]
    async fn test_tls_legacy_raw_probe_maps_clean_peer_close_to_not_supported() {
        let addr = spawn_probe_response_server(Vec::new()).await;

        assert_eq!(
            short_timeout_tester(addr)
                .test_tls_legacy_raw_on_ip(Protocol::TLS10, addr)
                .await
                .expect("a clean peer close should be classified"),
            ProtocolProbeOutcome::NotSupported
        );
    }

    #[tokio::test]
    async fn test_tls_legacy_raw_probe_rejects_oversized_sni() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener
            .local_addr()
            .expect("test listener should have an address");
        let server = tokio::spawn(async move {
            let _ = listener.accept().await.expect("test server should accept");
        });
        let tester =
            short_timeout_tester(addr).with_sni(Some("x".repeat(usize::from(u16::MAX) + 1)));

        assert_eq!(
            tester
                .test_tls_legacy_raw_on_ip(Protocol::TLS10, addr)
                .await
                .expect("an oversized SNI should be an inconclusive probe"),
            ProtocolProbeOutcome::Inconclusive
        );
        server.await.expect("test server should finish");
    }

    #[tokio::test]
    async fn test_tls_legacy_raw_probe_classifies_oversized_and_truncated_records() {
        for response in [
            vec![CONTENT_TYPE_HANDSHAKE, 0x03, 0x03, 0xff, 0xff],
            vec![
                CONTENT_TYPE_HANDSHAKE,
                0x03,
                0x03,
                0x00,
                0x05,
                HANDSHAKE_TYPE_SERVER_HELLO,
            ],
        ] {
            let addr = spawn_probe_response_server(response).await;

            assert_eq!(
                short_timeout_tester(addr)
                    .test_tls_legacy_raw_on_ip(Protocol::TLS10, addr)
                    .await
                    .expect("incomplete TLS records should be classified"),
                ProtocolProbeOutcome::NotSupported
            );
        }
    }

    #[tokio::test]
    async fn test_tls_legacy_raw_probe_reads_past_a_warning_alert() {
        // Regression: a warning unrecognized_name alert ahead of the
        // ServerHello (Apache without a matching ServerName, `openssl
        // s_server -servername other`) was classified as a refusal, so TLS
        // 1.0 and 1.1 were reported as not supported.
        let mut response = vec![CONTENT_TYPE_ALERT, 0x03, 0x01, 0x00, 0x02, 0x01, 0x70];
        response.extend_from_slice(&server_hello_record(0x0301));
        let addr = spawn_probe_response_server(response).await;

        assert_eq!(
            short_timeout_tester(addr)
                .test_tls_legacy_raw_on_ip(Protocol::TLS10, addr)
                .await
                .expect("probe should classify the ServerHello"),
            ProtocolProbeOutcome::Supported
        );
    }

    #[tokio::test]
    async fn test_tls_legacy_raw_probe_times_out_without_server_response() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener
            .local_addr()
            .expect("test listener should have an address");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("test server should accept");
            let mut client_hello = [0; 512];
            let _ = socket
                .read(&mut client_hello)
                .await
                .expect("test server should observe ClientHello");
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let tester = short_timeout_tester(addr).with_read_timeout(Duration::from_millis(10));

        assert_eq!(
            tester
                .test_tls_legacy_raw_on_ip(Protocol::TLS10, addr)
                .await
                .expect("a missing TLS response should remain inconclusive"),
            ProtocolProbeOutcome::Inconclusive
        );
        server.await.expect("test server should finish");
    }

    #[tokio::test]
    async fn test_sslv2_probe_handles_fragmented_server_hello() {
        let addr =
            spawn_fragmented_probe_response_server(vec![0x80, 0x04, 0x04, 0x00, 0x00, 0x00], 2)
                .await;

        let tester = short_timeout_tester(addr);

        let outcome = tester
            .test_sslv2_on_ip(addr)
            .await
            .expect("fragmented SSLv2 response should be classified");

        assert_eq!(outcome, ProtocolProbeOutcome::Supported);
    }

    #[tokio::test]
    async fn test_sslv2_probe_handles_large_server_hello() {
        let record_len = 5000usize;
        let mut record = vec![0x80 | ((record_len >> 8) as u8), record_len as u8, 0x04];
        record.extend(vec![0u8; record_len - 1]);
        let addr = spawn_probe_response_server(record).await;

        let tester = short_timeout_tester(addr);

        let outcome = tester
            .test_sslv2_on_ip(addr)
            .await
            .expect("large SSLv2 response should be classified");

        assert_eq!(outcome, ProtocolProbeOutcome::Supported);
    }

    #[tokio::test]
    async fn test_sslv2_probe_handles_three_byte_header_server_hello() {
        let addr =
            spawn_probe_response_server(vec![0x00, 0x04, 0x00, 0x04, 0x00, 0x00, 0x00]).await;

        let tester = short_timeout_tester(addr);

        let outcome = tester
            .test_sslv2_on_ip(addr)
            .await
            .expect("SSLv2 response should be classified");

        assert_eq!(outcome, ProtocolProbeOutcome::Supported);
    }

    #[tokio::test]
    async fn test_sslv2_probe_rejects_client_only_message_from_server() {
        let addr = spawn_probe_response_server(vec![0x80, 0x04, 0x02, 0x00, 0x00, 0x00]).await;

        let tester = short_timeout_tester(addr);

        let outcome = tester
            .test_sslv2_on_ip(addr)
            .await
            .expect("SSLv2 response should be classified");

        assert_eq!(outcome, ProtocolProbeOutcome::NotSupported);
    }

    #[tokio::test]
    async fn test_sslv2_probe_truncated_known_record_is_inconclusive() {
        let addr = spawn_probe_response_server(vec![0x80, 0x06, 0x04, 0x00, 0x00, 0x00]).await;

        let tester = short_timeout_tester(addr);

        let outcome = tester
            .test_sslv2_on_ip(addr)
            .await
            .expect("truncated SSLv2 response should be classified");

        assert_eq!(outcome, ProtocolProbeOutcome::Inconclusive);
    }

    #[tokio::test]
    async fn test_sslv2_probe_classifies_empty_partial_and_non_sslv2_responses() {
        for (response, expected) in [
            (Vec::new(), ProtocolProbeOutcome::NotSupported),
            (vec![0x80], ProtocolProbeOutcome::Inconclusive),
            (vec![0x00, 0x04, 0x00], ProtocolProbeOutcome::Inconclusive),
            (
                vec![CONTENT_TYPE_HANDSHAKE, 0x03, 0x03, 0x00, 0x00],
                ProtocolProbeOutcome::NotSupported,
            ),
        ] {
            let addr = spawn_probe_response_server(response).await;
            let outcome = short_timeout_tester(addr)
                .test_sslv2_on_ip(addr)
                .await
                .expect("SSLv2 response should be classified");

            assert_eq!(outcome, expected);
        }
    }

    #[test]
    fn test_connection_reset_is_handshake_refusal() {
        use std::io::{Error, ErrorKind};
        assert!(is_handshake_refusal(&Error::from(
            ErrorKind::ConnectionReset
        )));
        assert!(is_handshake_refusal(&Error::from(
            ErrorKind::ConnectionAborted
        )));
        assert!(is_handshake_refusal(&Error::from(ErrorKind::BrokenPipe)));
    }

    #[test]
    fn test_timeout_error_is_not_handshake_refusal() {
        use std::io::{Error, ErrorKind};
        // A read timeout / would-block is ambiguous, not a definitive refusal.
        assert!(!is_handshake_refusal(&Error::from(ErrorKind::TimedOut)));
        assert!(!is_handshake_refusal(&Error::from(ErrorKind::WouldBlock)));
    }

    /// A reset goes to the probe's reset handling, which reads a reset the
    /// backend does not throttle as "not supported" (see the end-to-end
    /// tests reaching `test_tls_legacy_raw_on_ip`).
    #[test]
    fn legacy_tls_probe_maps_write_reset_to_a_reset() {
        use std::io::{Error, ErrorKind};

        assert_eq!(
            classify_legacy_tls_probe_result(
                Ok(Err(Error::from(ErrorKind::ConnectionReset))),
                Protocol::TLS10,
            ),
            ProtocolProbeOutcome::Reset
        );
        assert!(reset_or_closed(Error::from(ErrorKind::ConnectionReset)).is_err());
        assert!(matches!(
            reset_or_closed(Error::from(ErrorKind::UnexpectedEof)),
            Ok(None)
        ));
    }

    /// Regression: a protocol hello a throttling backend still reset after
    /// its runs read as "not supported", although its connection limiter,
    /// not the server, sent the reset. It has no verdict; the server's own
    /// reset (no throttling shown) keeps its answer.
    #[tokio::test]
    async fn a_reset_kept_by_a_throttling_backend_is_inconclusive() {
        let addr = SocketAddr::from(([192, 0, 2, 231], 443));
        let reset = || std::future::ready(Ok(ProtocolProbeOutcome::Reset));
        let outcome = settle_resets(addr, ProtocolProbeOutcome::NotSupported, reset).await;
        assert!(matches!(outcome, Ok(ProtocolProbeOutcome::NotSupported)));
        let pacer = crate::utils::test_support::fast_backend_pacer(addr);
        pacer.set_verdict(crate::utils::backend_pacer::ResetVerdict::Throttling);
        let outcome = settle_resets(addr, ProtocolProbeOutcome::NotSupported, reset).await;
        assert!(matches!(outcome, Ok(ProtocolProbeOutcome::Inconclusive)));
    }

    #[test]
    fn probe_runs_tell_resets_answers_and_failures_apart() {
        use crate::utils::backend_pacer::ProbeRun;
        let cases = [
            (Ok(ProtocolProbeOutcome::Reset), ProbeRun::Reset),
            (Ok(ProtocolProbeOutcome::Supported), ProbeRun::Answered),
            (Ok(ProtocolProbeOutcome::NotSupported), ProbeRun::Answered),
            (Ok(ProtocolProbeOutcome::Inconclusive), ProbeRun::Failed),
            (Err(crate::TlsError::Other("x".into())), ProbeRun::Failed),
        ];
        for (outcome, run) in cases {
            assert_eq!(probe_run(&outcome), run);
        }
    }

    #[tokio::test]
    async fn test_tls13_mtls_connector_error_is_propagated() {
        let _ = crate::utils::rustls_provider::install_default();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("test listener should bind");
        let addr = listener
            .local_addr()
            .expect("test listener should have addr");
        let accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
            .expect("test target should be valid");
        let mtls_config = MtlsConfig {
            cert_chain: vec![CertificateDer::from(vec![0x01, 0x02, 0x03])],
            private_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(vec![0x04, 0x05, 0x06])),
        };
        let tester = ProtocolTester::with_mtls(target, mtls_config)
            .with_connect_timeout(Duration::from_secs(1))
            .with_read_timeout(Duration::from_secs(1));

        let err = tester
            .test_tls13_on_ip(addr)
            .await
            .expect_err("invalid local mTLS config should not be inconclusive");
        accept_task.abort();

        assert!(matches!(err, crate::error::TlsError::MtlsError { .. }));
    }

    #[tokio::test]
    async fn tls12_protocol_probe_runs_feature_detection_against_local_tls_server() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("test certificate should be generated");
        let key = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );
        let config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key)
            .expect("test TLS server configuration should be valid");
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("test TLS listener should bind");
        let addr = listener
            .local_addr()
            .expect("test TLS listener should have an address");
        let server = tokio::spawn(async move {
            for _ in 0..5 {
                let (stream, _) = listener
                    .accept()
                    .await
                    .expect("test TLS server should accept");
                let _ = acceptor.accept(stream).await;
            }
        });
        let tester = ProtocolTester::new(example_target_for_addr(addr))
            .with_connect_timeout(Duration::from_secs(1))
            .with_read_timeout(Duration::from_secs(1))
            .with_bugs_mode(true);

        assert!(
            tester
                .test_protocol(Protocol::TLS12)
                .await
                .expect("successful TLS 1.2 protocol probe should be classified")
                .supported
        );
        server.await.expect("test TLS server should finish");
    }

    #[tokio::test]
    async fn tls13_protocol_probe_classifies_a_successful_loopback_handshake() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("test certificate should be generated");
        let key = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );
        let config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key)
            .expect("test TLS server configuration should be valid");
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("test TLS listener should bind");
        let addr = listener
            .local_addr()
            .expect("test TLS listener should have an address");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("test server should accept");
            acceptor
                .accept(stream)
                .await
                .expect("TLS 1.3 probe should complete a local handshake");
        });
        let tester = ProtocolTester::new(example_target_for_addr(addr))
            .with_connect_timeout(Duration::from_secs(1))
            .with_read_timeout(Duration::from_secs(1));

        assert_eq!(
            tester
                .test_tls13_on_ip(addr)
                .await
                .expect("TLS 1.3 probe should classify a successful handshake"),
            ProtocolProbeOutcome::Supported
        );
        server.await.expect("test TLS server task should finish");
    }

    /// A server whose only group is X25519MLKEM768 (OpenSSL `-groups
    /// X25519MLKEM768`) refused the classical-only probe with
    /// handshake_failure, so TLS 1.3 read as not supported.
    #[tokio::test]
    async fn tls13_probe_detects_a_server_accepting_only_x25519mlkem768() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("test certificate should be generated");
        let key = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        let config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("aws-lc-rs supports TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key)
            .expect("test TLS server configuration should be valid");
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("test TLS listener should bind");
        let addr = listener
            .local_addr()
            .expect("test TLS listener should have an address");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("test server should accept");
            let tls = acceptor
                .accept(stream)
                .await
                .expect("the probe should negotiate X25519MLKEM768");
            tls.get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name())
        });
        let tester = ProtocolTester::new(example_target_for_addr(addr))
            .with_connect_timeout(Duration::from_secs(2))
            .with_read_timeout(Duration::from_secs(2));

        assert_eq!(
            tester
                .test_tls13_on_ip(addr)
                .await
                .expect("TLS 1.3 probe should run"),
            ProtocolProbeOutcome::Supported
        );
        assert_eq!(
            server.await.expect("test TLS server task should finish"),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
    }

    #[tokio::test]
    async fn tls13_probe_detects_an_ml_dsa_only_server() {
        let addr = crate::utils::test_support::spawn_ml_dsa_tls13_server(1);
        let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
            .expect("test target should be valid");
        let tester = ProtocolTester::new(target)
            .with_connect_timeout(Duration::from_secs(2))
            .with_read_timeout(Duration::from_secs(2));

        let outcome = tester
            .test_tls13_on_ip(addr)
            .await
            .expect("TLS 1.3 probe should run");

        assert_eq!(outcome, ProtocolProbeOutcome::Supported);
    }

    #[tokio::test]
    async fn test_tls13_transport_anomaly_is_inconclusive() {
        let _ = crate::utils::rustls_provider::install_default();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("test listener should bind");
        let addr = listener
            .local_addr()
            .expect("test listener should have addr");

        let accept_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("test server should accept");
            let mut buf = [0u8; 512];
            let _ = socket
                .read(&mut buf)
                .await
                .expect("test server should observe client hello");
        });

        let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
            .expect("test target should be valid");
        let tester = ProtocolTester::new(target)
            .with_connect_timeout(Duration::from_secs(1))
            .with_read_timeout(Duration::from_secs(1));

        let outcome = tester
            .test_tls13_on_ip(addr)
            .await
            .expect("test should not error");
        accept_task.await.expect("test server task should complete");

        assert_eq!(outcome, ProtocolProbeOutcome::Inconclusive);
    }

    #[tokio::test]
    async fn tls13_protocol_probe_timeout_is_inconclusive() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("test listener should bind");
        let addr = listener
            .local_addr()
            .expect("test listener should have an address");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("test server should accept");
            let mut client_hello = [0; 512];
            assert!(
                socket
                    .read(&mut client_hello)
                    .await
                    .expect("test server should read ClientHello")
                    > 0
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let tester = ProtocolTester::new(example_target_for_addr(addr))
            .with_connect_timeout(Duration::from_secs(1))
            .with_read_timeout(Duration::from_millis(5));

        assert_eq!(
            tester
                .test_tls13_on_ip(addr)
                .await
                .expect("probe timeout should be an inconclusive outcome"),
            ProtocolProbeOutcome::Inconclusive
        );
        server.await.expect("test server task should finish");
    }

    #[tokio::test]
    async fn sslv2_probe_is_inconclusive_when_starttls_negotiation_fails() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener
            .local_addr()
            .expect("test listener should have an address");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("test server should accept");
            socket
                .write_all(b"invalid SMTP greeting\r\n")
                .await
                .expect("test server should send its greeting");
        });
        let tester =
            short_timeout_tester(addr).with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP));

        assert_eq!(
            tester
                .test_sslv2_on_ip(addr)
                .await
                .expect("STARTTLS failure should remain inconclusive"),
            ProtocolProbeOutcome::Inconclusive
        );
        server.await.expect("test server should finish");
    }

    #[tokio::test]
    async fn rdp_preamble_failures_leave_sslv2_and_legacy_tls_inconclusive() {
        for protocol in [Protocol::SSLv2, Protocol::TLS10] {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("test listener should bind");
            let addr = listener
                .local_addr()
                .expect("test listener should have an address");
            let server = tokio::spawn(async move {
                let _ = listener.accept().await.expect("test server should accept");
            });
            let tester = short_timeout_tester(addr)
                .with_starttls(Some(crate::starttls::StarttlsProtocol::RDP));

            let outcome = match protocol {
                Protocol::SSLv2 => tester.test_sslv2_on_ip(addr).await,
                Protocol::TLS10 => tester.test_tls_legacy_raw_on_ip(protocol, addr).await,
                _ => unreachable!("fixture only tests RDP preambles for legacy probes"),
            }
            .expect("RDP negotiation failures should remain inconclusive");

            assert_eq!(outcome, ProtocolProbeOutcome::Inconclusive);
            server.await.expect("test server should finish");
        }
    }

    #[tokio::test]
    async fn tls12_and_tls13_probes_are_inconclusive_when_starttls_fails() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener
            .local_addr()
            .expect("test listener should have an address");
        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut socket, _) = listener.accept().await.expect("test server should accept");
                socket
                    .write_all(b"invalid SMTP greeting\r\n")
                    .await
                    .expect("test server should send its greeting");
            }
        });
        let tester =
            short_timeout_tester(addr).with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP));

        assert_eq!(
            tester
                .test_tls12_with_openssl_on_ip(addr)
                .await
                .expect("TLS 1.2 should treat STARTTLS failure as inconclusive"),
            ProtocolProbeOutcome::Inconclusive
        );
        assert_eq!(
            tester
                .test_tls_legacy_raw_on_ip(Protocol::TLS10, addr)
                .await
                .expect("legacy TLS should treat STARTTLS failure as inconclusive"),
            ProtocolProbeOutcome::Inconclusive
        );
        assert_eq!(
            tester
                .test_tls13_on_ip(addr)
                .await
                .expect("TLS 1.3 should treat STARTTLS failure as inconclusive"),
            ProtocolProbeOutcome::Inconclusive
        );
        server.await.expect("test server should finish");
    }

    /// A STARTTLS SMTP server that holds one session per client at a time
    /// and answers any other `421` after its greeting pause, as Postfix
    /// (`smtpd_client_connection_count_limit`) does. Sessions inside the
    /// limit get a real TLS 1.2/1.3 handshake.
    fn spawn_one_session_smtp_server() -> u16 {
        use std::io::{BufRead, BufReader, Write};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let identity = rcgen::generate_simple_self_signed(vec!["example.com".to_string()])
            .expect("identity should build");
        let mut builder =
            openssl::ssl::SslAcceptor::mozilla_intermediate_v5(openssl::ssl::SslMethod::tls())
                .expect("acceptor should build");
        let key = openssl::pkey::PKey::private_key_from_der(&identity.signing_key.serialize_der())
            .expect("key");
        builder.set_private_key(&key).expect("key should apply");
        let cert = openssl::x509::X509::from_der(identity.cert.der()).expect("cert");
        builder.set_certificate(&cert).expect("cert should apply");
        let acceptor = Arc::new(builder.build());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let port = listener.local_addr().expect("local address").port();
        let active = Arc::new(AtomicUsize::new(0));
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let refused = active.fetch_add(1, Ordering::SeqCst) >= 1;
                let (acceptor, active) = (Arc::clone(&acceptor), Arc::clone(&active));
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(50));
                    let mut writer = stream.try_clone().expect("stream should clone");
                    if refused {
                        writer.write_all(b"421 4.7.0 Too many connections\r\n").ok();
                        active.fetch_sub(1, Ordering::SeqCst);
                        return;
                    }
                    writer.write_all(b"220 mx.example.com ESMTP\r\n").ok();
                    let mut reader =
                        BufReader::new(stream.try_clone().expect("stream should clone"));
                    let mut line = String::new();
                    while reader.read_line(&mut line).is_ok_and(|read| read > 0) {
                        let command = line.trim_end().to_ascii_uppercase();
                        line.clear();
                        if command.starts_with("EHLO") {
                            writer
                                .write_all(b"250-mx.example.com\r\n250 STARTTLS\r\n")
                                .ok();
                        } else if command == "STARTTLS" {
                            writer.write_all(b"220 2.0.0 Ready to start TLS\r\n").ok();
                            if let Ok(mut tls) = acceptor.accept(stream) {
                                let mut buffer = [0u8; 256];
                                while matches!(std::io::Read::read(&mut tls, &mut buffer), Ok(n) if n > 0)
                                {
                                }
                            }
                            break;
                        }
                    }
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        port
    }

    /// A server that serves one connection at a time: it reads each
    /// ClientHello and answers it with an alert `delay` later, skipping a
    /// connection the client already closed.
    fn spawn_one_at_a_time_server(delay: Duration) -> SocketAddr {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local addr");
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut hello = [0u8; 2048];
                if stream.read(&mut hello).unwrap_or(0) == 0 {
                    continue;
                }
                stream.set_nonblocking(true).expect("nonblocking");
                let closed = matches!(stream.read(&mut hello), Ok(0));
                if closed {
                    continue;
                }
                std::thread::sleep(delay);
                let _ = stream.write_all(&[0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x28]);
            }
        });
        addr
    }

    /// Regression (a server that takes about 2 s per handshake, one
    /// connection at a time): the protocols probed side by side waited
    /// behind each other past their timeout, so TLS 1.2 and TLS 1.3 were
    /// reported inconclusive. A server that answered some probes has the
    /// rest probed again one at a time, and since that many handshakes at
    /// its quiet handshake time outlast the timeout, its connections are
    /// paced one handshake apart.
    #[tokio::test]
    async fn protocols_queued_behind_each_other_are_probed_again_one_at_a_time() {
        // The first probe answers 600 ms inside its 1 s timeout; the others
        // wait behind it past the timeout (1.2 s, 1.8 s, 2.4 s). A starved
        // runtime polls a probe's timeout late and finds its answer already
        // there, so the last one keeps 1.4 s of slack on a loaded CI runner.
        let delay = Duration::from_millis(600);
        let addr = spawn_one_at_a_time_server(delay);
        let (pacer, _) = crate::utils::backend_pacer::share(&[addr]);
        pacer.handshake_answered(delay, 0);
        let tester = ProtocolTester::new(example_target_for_addr(addr))
            .with_protocol_filter(Some(vec![
                Protocol::TLS10,
                Protocol::TLS11,
                Protocol::TLS12,
                Protocol::TLS13,
            ]))
            .with_max_concurrent_probes(4)
            .with_connect_timeout(Duration::from_secs(2))
            .with_read_timeout(Duration::from_millis(1000));

        let (logs, guard) = crate::test_tracing::capture_json_logs();
        let results = tester
            .test_all_protocols()
            .await
            .expect("protocol probes should run");
        drop(guard);
        let logs = String::from_utf8(logs.lock().expect("log buffer").clone()).expect("UTF-8 logs");

        assert!(
            results
                .iter()
                .all(|result| !result.inconclusive && !result.supported),
            "{results:?}"
        );
        assert_eq!(
            pacer.service_epoch(),
            1,
            "paced one handshake apart: {results:?}"
        );
        assert!(logs.contains("probed_side_by_side"), "{logs}");
    }

    /// A target that answered no probe side by side is not probed again:
    /// the phase's liveness recheck tells a target gone from a slow one.
    #[tokio::test]
    async fn a_target_that_answered_no_probe_is_not_probed_again() {
        let silent = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = silent.local_addr().expect("local addr");
        let tester = ProtocolTester::new(example_target_for_addr(addr))
            .with_protocol_filter(Some(vec![Protocol::TLS12, Protocol::TLS13]))
            .with_connect_timeout(Duration::from_secs(2))
            .with_read_timeout(Duration::from_millis(150));
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        let results = tester.test_all_protocols().await.expect("probes run");
        drop(guard);
        drop(silent);
        let logs = String::from_utf8(logs.lock().expect("log buffer").clone()).expect("UTF-8 logs");
        assert!(
            results.iter().all(|result| result.inconclusive),
            "{results:?}"
        );
        assert!(!logs.contains("protocol.probe.retried_alone"), "{logs}");
    }

    /// Regression (fastmail MX): the protocol probes run at once, so a mail
    /// server with a per-client session limit answered some of them `421`
    /// and those protocols were reported inconclusive (TLS 1.3 then had no
    /// cipher list at all). Inconclusive STARTTLS probes are retried one at
    /// a time.
    #[tokio::test]
    async fn starttls_protocols_refused_by_a_session_limit_are_probed_again() {
        let port = spawn_one_session_smtp_server();
        let target = Target::with_ips(
            "example.com".to_string(),
            port,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .expect("target should build");
        let tester = ProtocolTester::new(target)
            .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP))
            .with_protocol_filter(Some(vec![Protocol::TLS12, Protocol::TLS13]))
            .with_connect_timeout(Duration::from_secs(2))
            .with_read_timeout(Duration::from_secs(2));

        let (logs, guard) = crate::test_tracing::capture_json_logs();
        let results = tester
            .test_all_protocols()
            .await
            .expect("protocol probes should run");
        drop(guard);
        let logs = String::from_utf8(logs.lock().expect("log buffer").clone()).expect("UTF-8 logs");

        for result in &results {
            assert!(
                result.supported,
                "{:?} not supported: {logs}",
                result.protocol
            );
            assert!(!result.inconclusive, "{:?}: {logs}", result.protocol);
        }
        assert!(logs.contains("protocol.probe.retried_alone"), "{logs}");
    }
}
