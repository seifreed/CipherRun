// CipherRun - Local address-family reachability filter
// Copyright (C) 2025 Marc Rivero López
// Licensed under GPL-3.0

//! TCP reachability preflight for the resolved target addresses.
//!
//! A hostname with both A and AAAA records is scanned on every address by
//! default. When the scanning host has no working IPv6 (or IPv4) route, every
//! probe against those addresses waits for the connect timeout and is retried,
//! which multiplies scan time (minutes per address) and feeds results made only
//! of timeouts into the conservative multi-IP aggregation, turning every
//! protocol verdict "Inconclusive". That is a property of the scanner's
//! network, not of the server, so when *no* address of one family is reached
//! by a plain TCP connect while the other family has at least one reachable
//! address, the unreachable family is removed before scanning. A refused
//! connection counts as reached: the reset came from the server's host, so
//! the family is routable and the address is a real endpoint whose service
//! is down, which clients can land on and the scan reports as a failed
//! address (SSL Labs lists every resolved address as an endpoint, failed
//! ones included). A partial outage inside a reachable family is left
//! untouched.
//!
//! When the caller asks for it, the same single connect per address also
//! gates the scan: if no address accepts a TCP connection at all there is
//! nothing to scan, and running every phase against timeouts would only
//! produce a report made of missing data. The gate also sends one
//! ClientHello (after the STARTTLS upgrade, for STARTTLS targets) on that
//! connection: a service that accepts TCP but never answers (not a TLS
//! service, or one waiting for the client to speak another protocol) is
//! refused like an unreachable one, as testssl.sh's and sslyze's
//! connectivity checks do, instead of timing out in every scan phase.
//! Before refusing, the gate retries once with an SSLv2 CLIENT-HELLO on a
//! new connection: an SSLv2-only server reads the TLS record header as an
//! SSLv2 one announcing thousands of bytes and waits for them silently.
//!
//! Behind `--proxy` the gate's connections go through the proxy's tunnel, so
//! a proxy that cannot reach the target, or a silent target behind it, is
//! refused the same way; the address-family drop is skipped there, since the
//! scanning host's own routes do not decide what the proxy can reach.

use crate::error::TlsError;
use crate::scanner::probe_status::ErrorType;
use crate::utils::network::Target;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Result of one plain TCP connect attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TcpOutcome {
    Connected,
    /// TCP connected, but the STARTTLS negotiation got no reply in time.
    NoStarttlsReply,
    /// TCP connected, but the server refused the STARTTLS upgrade (an SMTP
    /// `554` greeting, no STARTTLS capability, a `454` reply, a close): the
    /// negotiator's error, whose server text is already escaped.
    StarttlsRefused(String),
    /// TCP connected (and STARTTLS upgraded), but the ClientHello got no
    /// reply in time.
    NoTlsReply,
    /// TCP connected, but the reply to the ClientHello is not a TLS or
    /// SSLv2 record (a plain HTTP, SMTP or SSH service): the first bytes
    /// received, escaped, and the `-t` STARTTLS protocol whose plaintext
    /// greeting they look like, when the probe sent no STARTTLS itself.
    NotTls {
        reply: String,
        starttls: Option<StarttlsHint>,
    },
    /// TCP connected, but the RDP X.224 negotiation failed: the reply was
    /// not an RDP Connection Confirm, or the RDP server refused every
    /// TLS-based security protocol, so no TLS handshake can follow.
    RdpNegotiationFailed(String),
    TimedOut,
    Refused,
    Failed(ErrorKind),
    /// `--proxy` could not open a tunnel to the address; the proxy's
    /// answer (HTTP status line or SOCKS5 reply, escaped) or the failure to
    /// reach the proxy itself.
    ProxyFailed(String),
}

impl TcpOutcome {
    fn from_error_kind(kind: ErrorKind) -> Self {
        match kind {
            ErrorKind::ConnectionRefused => Self::Refused,
            ErrorKind::TimedOut => Self::TimedOut,
            other => Self::Failed(other),
        }
    }

    fn describe(&self) -> String {
        match self {
            Self::Connected => "connected".to_string(),
            Self::NoStarttlsReply => {
                "connection accepted, but no reply to the STARTTLS negotiation".to_string()
            }
            Self::StarttlsRefused(reason) => {
                format!("connection accepted, but the STARTTLS negotiation failed: {reason}")
            }
            Self::NoTlsReply => {
                "connection accepted, but no reply to a TLS ClientHello; not a TLS/SSL service?"
                    .to_string()
            }
            Self::NotTls { reply, starttls } => {
                let hint = starttls.map_or(String::new(), |hint| {
                    format!(
                        "; it looks like a plaintext {} greeting, try {} to scan TLS after STARTTLS",
                        hint.service, hint.flags
                    )
                });
                format!(
                    "connection accepted, but the reply to a TLS ClientHello is not TLS/SSL (\"{reply}\"); not a TLS/SSL service{hint}"
                )
            }
            Self::RdpNegotiationFailed(reason) => {
                format!("connection accepted, but the RDP negotiation failed: {reason}")
            }
            Self::TimedOut => "connection timed out".to_string(),
            Self::Refused => "connection refused".to_string(),
            Self::Failed(kind) => format!("connection failed: {kind}"),
            Self::ProxyFailed(answer) => format!("the proxy could not connect to it ({answer})"),
        }
    }

    /// The address accepted a TCP connection, whether or not it then
    /// answered the handshake probe.
    fn tcp_connected(&self) -> bool {
        matches!(
            self,
            Self::Connected
                | Self::NoStarttlsReply
                | Self::StarttlsRefused(_)
                | Self::NoTlsReply
                | Self::NotTls { .. }
                | Self::RdpNegotiationFailed(_)
        )
    }

    /// The address's host answered the connect, by accepting it or by
    /// refusing it: the family is routable from this host.
    fn reached(&self) -> bool {
        self.tcp_connected() || *self == Self::Refused
    }

    /// [`Self::describe`] for a recheck of a target that already answered
    /// the gate as a TLS service: a silent or garbled reply shows it stopped
    /// answering, not that the port is no TLS service.
    fn describe_after_gate(&self) -> String {
        match self {
            Self::NoTlsReply => {
                "connection accepted, but no reply to a TLS ClientHello".to_string()
            }
            Self::NotTls { reply, .. } => {
                format!(
                    "connection accepted, but the reply to a TLS ClientHello is not TLS/SSL (\"{reply}\")"
                )
            }
            other => other.describe(),
        }
    }

    /// Nothing answered in time: the connect, or the probe after it.
    fn timed_out(&self) -> bool {
        matches!(
            self,
            Self::TimedOut | Self::NoStarttlsReply | Self::NoTlsReply
        )
    }

    /// The address accepted the connection and answered, but not with a
    /// handshake the scan can continue.
    fn handshake_failed(&self) -> bool {
        matches!(
            self,
            Self::NotTls { .. } | Self::StarttlsRefused(_) | Self::RdpNegotiationFailed(_)
        )
    }
}

/// STARTTLS upgrade the handshake probe performs before its ClientHello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StarttlsUpgrade {
    pub(crate) protocol: crate::starttls::StarttlsProtocol,
    pub(crate) hostname: String,
    pub(crate) server_mode: bool,
}

/// One ClientHello sent on the gate's TCP connection: any reply (a record,
/// an alert, a close or a reset) shows a live service; silence until
/// `reply_timeout` shows a service that will never answer the scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HandshakeProbe {
    pub(crate) client_hello: Vec<u8>,
    /// Sent on a second connection when `client_hello` gets no reply.
    pub(crate) sslv2_client_hello: Vec<u8>,
    pub(crate) starttls: Option<StarttlsUpgrade>,
    pub(crate) reply_timeout: Duration,
    /// Added to the TLS ClientHello's `reply_timeout`: the time a server
    /// that serves one connection at a time may still need for connections
    /// of the scan queued ahead of this one (see [`recheck_first_address`]).
    pub(crate) queued_wait: Duration,
}

impl HandshakeProbe {
    /// A TLS 1.2 ClientHello offering the broad probe suites, padded to 512
    /// bytes when its handshake message would fall in the 256-511 byte range
    /// that some F5 BIG-IP versions never answer (RFC 7685 section 1).
    pub(crate) fn new(
        sni: Option<&str>,
        starttls: Option<StarttlsUpgrade>,
        reply_timeout: Duration,
    ) -> crate::Result<Self> {
        use crate::protocols::handshake::ClientHelloBuilder;
        let mut builder = ClientHelloBuilder::new(crate::protocols::Protocol::TLS12);
        builder.for_broad_compatibility();
        if let Some(sni) = sni {
            builder.add_sni(sni)?;
        }
        builder.add_supported_groups(&[0x001d, 0x0017, 0x0018])?;
        builder.add_ec_point_formats();
        builder.add_signature_algorithms(&[
            (0x04, 0x03),
            (0x05, 0x03),
            (0x08, 0x04),
            (0x04, 0x01),
            (0x05, 0x01),
        ])?;
        // Handshake message length: the record minus its 5-byte header.
        let unpadded = builder.build()?.len() - 5;
        if (256..512).contains(&unpadded) {
            // The padding extension adds a 4-byte header to its body.
            builder.add_padding(512usize.saturating_sub(unpadded + 4))?;
        }
        Ok(Self {
            client_hello: builder.build()?,
            sslv2_client_hello: crate::protocols::tester::sslv2_wire::build_client_hello()?,
            starttls,
            reply_timeout,
            queued_wait: Duration::ZERO,
        })
    }

    /// The gate's probe for a scan of `hostname` under `request`: the
    /// STARTTLS upgrade it configures, its SNI, and a reply timeout of the
    /// socket timeout (default 10 s).
    pub(crate) fn for_request(
        request: &crate::application::ScanRequest,
        hostname: &str,
    ) -> crate::Result<Self> {
        let starttls = request.starttls_protocol().map(|protocol| StarttlsUpgrade {
            protocol,
            hostname: request
                .starttls
                .xmpphost
                .clone()
                .unwrap_or_else(|| hostname.to_string()),
            server_mode: request.starttls_server_mode(),
        });
        let sni = crate::utils::network::sni_hostname_for_target(
            hostname,
            request.tls.sni_name.as_deref(),
        );
        let reply_timeout =
            Duration::from_secs(request.connection.socket_timeout.unwrap_or(10).max(1));
        Self::new(sni.as_deref(), starttls, reply_timeout)
    }

    /// Probe one connected stream: TLS first, then, when the server stays
    /// silent, SSLv2 on a fresh connection to `addr`.
    async fn probe(
        &self,
        stream: TcpStream,
        addr: SocketAddr,
        connect_timeout: Duration,
    ) -> TcpOutcome {
        let reply_timeout = self.reply_timeout.saturating_add(self.queued_wait);
        let outcome = self
            .run(stream, addr, &self.client_hello, reply_timeout)
            .await;
        if outcome == TcpOutcome::Connected
            && crate::utils::backend_pacer::for_addr(addr)
                .is_some_and(|pacer| pacer.needs_second_sample(addr))
        {
            #[rustfmt::skip]
            tracing::debug!(event_name = "scan.target.handshake_resampled", operation = "tcp_reachability", outcome = "resampling", "First handshake answered slowly; sending one more to measure the server's handshake time");
            // The resample only refines the handshake time: a failure keeps
            // the first measurement and the first reply's verdict.
            match open(addr, connect_timeout).await {
                Ok(stream) => {
                    self.run(stream, addr, &self.client_hello, reply_timeout)
                        .await;
                }
                Err(failed) => {
                    #[rustfmt::skip]
                    tracing::debug!(event_name = "scan.target.handshake_resample_failed", operation = "tcp_reachability", failure = %failed.describe(), outcome = "first_sample_kept", "Second handshake could not connect; keeping the first handshake time");
                }
            }
        }
        if outcome != TcpOutcome::NoTlsReply {
            return outcome;
        }
        let retry = match open(addr, connect_timeout).await {
            Ok(stream) => {
                self.run(stream, addr, &self.sslv2_client_hello, self.reply_timeout)
                    .await
            }
            Err(retry) => retry,
        };
        if retry == TcpOutcome::Connected {
            #[rustfmt::skip]
            tracing::info!(event_name = "scan.target.sslv2_only_reply", operation = "tcp_reachability", outcome = "answered", "No reply to a TLS ClientHello but an SSLv2 CLIENT-HELLO was answered; scanning");
            return TcpOutcome::Connected;
        }
        #[rustfmt::skip]
        tracing::debug!(event_name = "scan.target.sslv2_probe_unanswered", operation = "tcp_reachability", retry_outcome = %retry.describe(), outcome = "silent", "SSLv2 CLIENT-HELLO retry after a silent TLS ClientHello got no reply either");
        TcpOutcome::NoTlsReply
    }

    async fn run(
        &self,
        mut stream: TcpStream,
        addr: SocketAddr,
        client_hello: &[u8],
        reply_timeout: Duration,
    ) -> TcpOutcome {
        let mut started = tokio::time::Instant::now();
        let pacer = crate::utils::backend_pacer::for_addr(addr);
        let mut opened_before = pacer.as_ref().map_or(0, |pacer| pacer.opened());
        if let Some(upgrade) = &self.starttls {
            let negotiator = crate::starttls::protocols::get_negotiator(
                upgrade.protocol,
                upgrade.hostname.clone(),
                upgrade.server_mode,
            );
            match crate::starttls::protocols::negotiate_starttls_reopening(
                addr,
                negotiator.as_ref(),
                &mut stream,
                self.reply_timeout,
            )
            .await
            {
                Ok(None) => {}
                // The session refused on the first connection was opened
                // again after the backend's pause: the handshake is timed
                // from that connection.
                Ok(Some((reopened, opened))) => (started, opened_before) = (reopened, opened),
                Err(TlsError::Timeout { .. }) => return TcpOutcome::NoStarttlsReply,
                // A failed X.224 exchange leaves every phase without a TLS
                // layer to reach: the service is not RDP, or refuses TLS.
                Err(error) if upgrade.protocol == crate::starttls::StarttlsProtocol::RDP => {
                    #[rustfmt::skip]
                    tracing::warn!(event_name = "scan.target.rdp_negotiation_failed", operation = "tcp_reachability", error_code = error.observability_code(), error = %error, outcome = "refused", "RDP negotiation failed; no TLS handshake can follow");
                    return TcpOutcome::RdpNegotiationFailed(error.to_string());
                }
                // Every scan phase negotiates STARTTLS first, so a refusal
                // here would only turn each verdict into an inconclusive one
                // (testssl.sh gives up on "STARTTLS handshake failed").
                Err(error) => {
                    #[rustfmt::skip]
                    tracing::warn!(event_name = "scan.target.starttls_refused", operation = "tcp_reachability", error_code = error.observability_code(), error = %error, outcome = "refused", "STARTTLS negotiation failed; no TLS handshake can follow");
                    return TcpOutcome::StarttlsRefused(error.to_string());
                }
            }
        }
        // Room for a mail greeting's service name after the host name.
        let mut reply = [0u8; 256];
        let exchange = async {
            stream.write_all(client_hello).await?;
            stream.read(&mut reply).await
        };
        match tokio::time::timeout(reply_timeout, exchange).await {
            Ok(Ok(read)) if read > 0 && !is_tls_or_sslv2_record_start(reply[0]) => {
                let starttls = match self.starttls {
                    Some(_) => None,
                    None => starttls_hint(&reply[..read]),
                };
                let service = starttls.map_or("", |hint| hint.service);
                #[rustfmt::skip]
                tracing::debug!(event_name = "scan.target.not_tls", operation = "tcp_reachability", reply_bytes = read, starttls_service = service, outcome = "refused", "Reply to the TLS ClientHello is not a TLS/SSL record; not a TLS/SSL service");
                TcpOutcome::NotTls {
                    reply: reply[..read.min(QUOTED_REPLY_BYTES)]
                        .escape_ascii()
                        .to_string(),
                    starttls,
                }
            }
            // A TLS record: the server served this connection.
            Ok(Ok(read)) if read > 0 => {
                if let Some(pacer) = pacer {
                    pacer.handshake_answered(addr, started.elapsed(), opened_before);
                }
                TcpOutcome::Connected
            }
            // A close or a reset: something answered the ClientHello.
            Ok(_) => TcpOutcome::Connected,
            Err(_) => TcpOutcome::NoTlsReply,
        }
    }
}

/// How much of a non-TLS reply the error quotes.
const QUOTED_REPLY_BYTES: usize = 16;

/// A STARTTLS protocol a non-TLS reply looks like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StarttlsHint {
    /// The plaintext protocol, as the error names it.
    service: &'static str,
    /// The `-t` flag(s) to suggest.
    flags: &'static str,
}

/// The STARTTLS protocol whose plaintext greeting (or reply to garbage)
/// starts `reply`, as testssl.sh points a plaintext port at `--starttls`:
/// a `220` greeting is FTP, SMTP or LMTP (RFC 959, RFC 5321, RFC 2033; SMTP
/// or FTP when it names none), `200`/`201` NNTP (RFC 3977 section 5.1),
/// `* OK`/`* PREAUTH` IMAP (RFC 9051), `+OK` POP3 (RFC 1939), a quoted
/// capability line ManageSieve (RFC 5804 section 1.7), a prefixed `NOTICE`
/// or `ERROR` IRC (RFC 2812), an XML stream XMPP (RFC 6120), an LDAPMessage
/// with messageID 0 carrying an extendedResp LDAP's Notice of Disconnection
/// (RFC 4511 section 4.4.1), and a protocol-10 handshake packet MySQL's
/// initial greeting.
fn starttls_hint(reply: &[u8]) -> Option<StarttlsHint> {
    let hint = |service, flags| Some(StarttlsHint { service, flags });
    let text = String::from_utf8_lossy(reply).to_ascii_uppercase();
    if text.starts_with("220") {
        if text.contains("FTP") {
            return hint("FTP", "-t ftp");
        }
        if text.contains("LMTP") {
            return hint("LMTP", "-t lmtp");
        }
        if text.contains("SMTP") || text.contains("MAIL") {
            return hint("SMTP", "-t smtp");
        }
        return hint("SMTP or FTP", "-t smtp or -t ftp");
    }
    if text.starts_with("* OK") || text.starts_with("* PREAUTH") {
        return hint("IMAP", "-t imap");
    }
    if text.starts_with("+OK") {
        return hint("POP3", "-t pop3");
    }
    if text.starts_with("200 ") || text.starts_with("201 ") {
        return hint("NNTP", "-t nntp");
    }
    if text.starts_with("\"IMPLEMENTATION\"") || text.starts_with("\"SIEVE\"") {
        return hint("ManageSieve", "-t sieve");
    }
    let irc_prefixed = text.starts_with(':') && text.contains(" NOTICE ");
    if irc_prefixed || text.starts_with("NOTICE AUTH") || text.starts_with("ERROR :") {
        return hint("IRC", "-t irc");
    }
    if text.starts_with("<?XML") || text.starts_with("<STREAM") {
        return hint("XMPP", "-t xmpp");
    }
    if reply.first() == Some(&0x30)
        && reply
            .windows(4)
            .any(|window| window == [0x02, 0x01, 0x00, 0x78])
    {
        return hint("LDAP", "-t ldap");
    }
    if reply.get(3) == Some(&0) && reply.get(4) == Some(&0x0a) {
        return hint("MySQL", "-t mysql");
    }
    None
}

/// Whether a reply byte can start what a TLS/SSL server sends: a TLS record
/// (content types 20-24: change_cipher_spec, alert, handshake, application
/// data, heartbeat; RFC 8446 section 5.1, RFC 6520) or an SSLv2 record with a
/// two-byte header (high bit set). Text protocols (HTTP, SMTP, SSH banners)
/// start with printable ASCII, which is neither.
fn is_tls_or_sslv2_record_start(byte: u8) -> bool {
    (20..=24).contains(&byte) || byte & 0x80 != 0
}

async fn tcp_connect(
    addr: SocketAddr,
    connect_timeout: Duration,
    probe: Option<&HandshakeProbe>,
) -> TcpOutcome {
    match (open(addr, connect_timeout).await, probe) {
        (Ok(stream), Some(probe)) => probe.probe(stream, addr, connect_timeout).await,
        (Ok(_), None) => TcpOutcome::Connected,
        (Err(outcome), _) => outcome,
    }
}

/// Longest a recheck waits for connections of the scan the server may still
/// be serving, beyond its reply timeout: a server that went silent costs at
/// most this much more than one that answers at once.
const MAX_QUEUED_WAIT: Duration = Duration::from_secs(300);

/// How a recheck that got no answer starts its reason.
const STOPPED_ANSWERING: &str = "the target stopped answering during the scan: ";

/// Probe the first address of `target` once more with the gate's handshake.
/// A phase whose probes came back inconclusive calls it: an address that no
/// longer answers (the server went down mid-scan) is an `Err` naming it, so
/// the phase could not complete; one that answers leaves the inconclusive
/// verdicts as the server's answer.
pub(crate) async fn recheck_first_address(
    target: &Target,
    connect_timeout: Duration,
    probe: &HandshakeProbe,
) -> crate::Result<()> {
    // A server that serves one connection at a time still has to serve the
    // connections the scan opened (and may have given up on) before it
    // reaches this one; the check waits for them, at the server's own
    // handshake time each, up to `MAX_QUEUED_WAIT`.
    let queued_wait = crate::utils::target_addrs::first_socket_addr(target)
        .ok()
        .and_then(|addr| Some((addr, crate::utils::backend_pacer::for_addr(addr)?)))
        .map_or(Duration::ZERO, |(addr, pacer)| pacer.queued_work(addr))
        .min(MAX_QUEUED_WAIT);
    if !queued_wait.is_zero() {
        #[rustfmt::skip]
        tracing::debug!(event_name = "scan.target.recheck_waits_for_queue", operation = "tcp_reachability", queued_wait_ms = u64::try_from(queued_wait.as_millis()).unwrap_or(u64::MAX), "Recheck also waits for the connections of the scan the server may still be serving");
    }
    let probe = HandshakeProbe {
        queued_wait,
        ..probe.clone()
    };
    let result = first_address_answers(target, connect_timeout, &probe).await;
    if let Err(TlsError::TargetUnreachable { reason, .. }) = &result {
        let reason = reason.strip_prefix(STOPPED_ANSWERING).unwrap_or(reason);
        #[rustfmt::skip]
        tracing::warn!(event_name = "scan.target.stopped_answering", operation = "tcp_reachability", reason, outcome = "unreachable", "Target no longer answers the handshake probe; inconclusive phase results mean the phase could not complete");
    }
    result
}

/// [`recheck_first_address`] without its warning, for a check whose silence
/// may only mean the server was busy with the scan's other connections.
pub(crate) async fn first_address_answers(
    target: &Target,
    connect_timeout: Duration,
    probe: &HandshakeProbe,
) -> crate::Result<()> {
    let addr = crate::utils::target_addrs::first_socket_addr(target)?;
    // The recheck is one more connection of the scan to the backend: it
    // waits for the backend's pace, and a backend that blocks this client
    // gets none (each would only be refused or extend the block). A block
    // is the backend answering with refusals, reported as its own scan
    // warning and incomplete phase, not a target that stopped answering.
    let pacer = crate::utils::backend_pacer::for_addr(addr);
    if blocks_client(pacer.as_ref()) {
        return Ok(());
    }
    // A connection refused after the backend took connections of the scan
    // may be its limiter refusing SYNs: it is opened again after the shared
    // cooldown, as `connect_once` does for every other connection.
    let mut runs = crate::utils::backend_pacer::ResetRetry::new(addr);
    let outcome = loop {
        if let Some(pacer) = &pacer {
            pacer.wait_turn().await;
        }
        let outcome = tcp_connect(addr, connect_timeout, Some(probe)).await;
        if !runs.again(recheck_run(&outcome, pacer.as_ref())) {
            break outcome;
        }
    };
    if outcome == TcpOutcome::Connected || blocks_client(pacer.as_ref()) {
        return Ok(());
    }
    Err(TlsError::TargetUnreachable {
        target: addr.to_string(),
        reason: format!("{STOPPED_ANSWERING}{}", outcome.describe_after_gate()),
        timed_out: outcome.timed_out(),
        handshake_failed: outcome.handshake_failed(),
    })
}

/// Whether the first address of `target` serves one connection at a time:
/// a handshake sent while another connection is held open without a
/// ClientHello gets no answer within the address's queueing window, and is
/// answered within one more window once that connection closes. A
/// single-threaded server (OpenSSL `s_server`) blocks reading the idle
/// connection's hello, as it blocks on a test's connection that waits for an
/// answer, so the tests of a broad scan queued behind each other's
/// connections and timed out although the server answers every recheck once
/// they are done. The answer paces the backend one quiet handshake apart.
/// Two connections, and at most two windows: a server that answers beside
/// the idle connection, answers neither, or is already paced or blocking
/// this client is `false`.
pub(crate) async fn serves_one_connection_at_a_time(
    target: &Target,
    connect_timeout: Duration,
    probe: &HandshakeProbe,
) -> crate::Result<bool> {
    let addr = crate::utils::target_addrs::first_socket_addr(target)?;
    let Some(pacer) = crate::utils::backend_pacer::for_addr(addr) else {
        return Ok(false);
    };
    let window = pacer.queueing_window(addr);
    let Some(window) =
        window.filter(|_| pacer.service_epoch() == 0 && !blocks_client(Some(&pacer)))
    else {
        return Ok(false);
    };
    pacer.wait_turn().await;
    let held = open(addr, connect_timeout).await;
    pacer.wait_turn().await;
    let stream = open(addr, connect_timeout).await;
    let (Ok(held), Ok(mut stream)) = (held, stream) else {
        return Ok(false);
    };
    // The exchange a handshake makes, STARTTLS dialogue first: a protocol
    // whose client speaks first (PostgreSQL, LDAP, XMPP) answers nothing
    // until it is spoken to. A refused dialogue or a failed write completes
    // the exchange: the server answered beside the idle connection.
    let negotiator = probe.starttls.as_ref().map(|upgrade| {
        crate::starttls::protocols::get_negotiator(
            upgrade.protocol,
            upgrade.hostname.clone(),
            upgrade.server_mode,
        )
    });
    let mut reply = [0u8; 1];
    let exchange = async {
        if let Some(negotiator) = &negotiator {
            negotiator.negotiate_starttls(&mut stream).await?;
        }
        stream.write_all(&probe.client_hello).await?;
        Ok::<_, TlsError>(stream.read(&mut reply).await?)
    };
    tokio::pin!(exchange);
    let beside = tokio::time::timeout(window, &mut exchange).await.is_ok();
    let serial = !beside && {
        drop(held);
        let closed = tokio::time::Instant::now();
        let answered = tokio::time::timeout(window, &mut exchange).await;
        matches!(answered, Ok(Ok(read)) if read > 0)
            && pacer.held_connection_blocked(addr, window + closed.elapsed())
    };
    #[rustfmt::skip]
    tracing::debug!(event_name = "scan.target.serial_check", operation = "tcp_reachability", window_ms = u64::try_from(window.as_millis()).unwrap_or(u64::MAX), answered_beside_idle_connection = beside, serial, outcome = "checked", "Checked whether a handshake waits for an idle connection of the scan");
    Ok(serial)
}

/// How a recheck connection ended, for the backend's reset handling: a
/// refused connect is a reset once the backend took connections of the scan.
fn recheck_run(
    outcome: &TcpOutcome,
    pacer: Option<&crate::utils::backend_pacer::ProbePacer>,
) -> crate::utils::backend_pacer::ProbeRun {
    use crate::utils::backend_pacer::{ProbePacer, ProbeRun};
    match outcome {
        TcpOutcome::Connected => ProbeRun::Answered,
        TcpOutcome::Refused if pacer.is_some_and(ProbePacer::connections_opened) => ProbeRun::Reset,
        _ => ProbeRun::Failed,
    }
}

/// Whether the backend `pacer` paces blocks this client.
fn blocks_client(pacer: Option<&crate::utils::backend_pacer::ProbePacer>) -> bool {
    let blocked = pacer.is_some_and(crate::utils::backend_pacer::ProbePacer::sessions_blocked);
    if blocked {
        #[rustfmt::skip]
        tracing::debug!(event_name = "scan.target.recheck_skipped", operation = "tcp_reachability", reason = "sessions_blocked", outcome = "skipped", "Backend blocks this client; the block, not the recheck, explains the inconclusive phase results");
    }
    blocked
}

/// One TCP connect to `addr` (through the scan's proxy, when one is set),
/// the failure as its [`TcpOutcome`].
async fn open(addr: SocketAddr, connect_timeout: Duration) -> Result<TcpStream, TcpOutcome> {
    if let Some(proxy) = crate::utils::network_runtime::current_proxy() {
        let host = addr.ip().to_string();
        return crate::utils::proxy::connect_via_proxy(&proxy, &host, addr.port(), connect_timeout)
            .await
            .map_err(|error| proxy_failed(&error));
    }
    match tokio::time::timeout(connect_timeout, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(error)) => Err(TcpOutcome::from_error_kind(error.kind())),
        Err(_) => Err(TcpOutcome::TimedOut),
    }
}

fn proxy_failed(error: &TlsError) -> TcpOutcome {
    #[rustfmt::skip]
    tracing::warn!(event_name = "scan.target.proxy_connect_failed", operation = "tcp_reachability", error_code = error.observability_code(), error = %error, outcome = "failed", "Proxy could not open a tunnel to the target address");
    TcpOutcome::ProxyFailed(error.to_string())
}

/// What the reachability probe must establish before a scan starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReachabilityGate {
    /// Only drop an unreachable address family; never refuse the target.
    Off,
    /// Refuse the target when no resolved address accepts a connection.
    AnyAddress,
    /// The scan uses only the first resolved address (`--first-ip-only`):
    /// refuse the target when that address does not accept a connection,
    /// even if a later one does.
    FirstAddress,
}

impl ReachabilityGate {
    fn requires_probe(self) -> bool {
        self != Self::Off
    }
}

/// No address the scan would use accepted a TCP connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unreachable {
    hostname: String,
    port: u16,
    outcomes: Vec<(IpAddr, TcpOutcome)>,
    /// Other resolved addresses that did accept a connection; non-empty only
    /// when the scan was restricted to the first address.
    reachable_elsewhere: Vec<IpAddr>,
    /// A `socks5h://` proxy was asked for the hostname, so the one outcome
    /// is the name's, not any locally resolved address's.
    by_name: bool,
}

impl Unreachable {
    /// The user-facing error: names only the target the user asked to scan,
    /// its resolved addresses and the connect failure kind.
    pub(crate) fn to_error(&self) -> TlsError {
        if let ([(ip, outcome)], false) = (
            self.outcomes.as_slice(),
            self.reachable_elsewhere.is_empty(),
        ) {
            let alternatives = self
                .reachable_elsewhere
                .iter()
                .map(IpAddr::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            return TlsError::TargetUnreachable {
                target: SocketAddr::new(*ip, self.port).to_string(),
                reason: format!(
                    "{}; --first-ip-only scans only the first resolved address of {}, other addresses accept connections: {alternatives}; pin one with --ip or drop --first-ip-only",
                    outcome.describe(),
                    self.hostname
                ),
                timed_out: outcome.timed_out(),
                handshake_failed: outcome.handshake_failed(),
            };
        }
        let single_literal = matches!(
            self.outcomes.as_slice(),
            [(ip, _)] if self.hostname.parse::<IpAddr>().ok() == Some(*ip)
        );
        let (target, reason) = if self.by_name {
            let reasons = self.outcomes.iter().map(|(_, outcome)| outcome.describe());
            (
                format!("{}:{}", self.hostname, self.port),
                reasons.collect::<Vec<_>>().join("; "),
            )
        } else if single_literal {
            let (ip, outcome) = &self.outcomes[0];
            (
                SocketAddr::new(*ip, self.port).to_string(),
                outcome.describe(),
            )
        } else {
            let reasons = self
                .outcomes
                .iter()
                .map(|(ip, outcome)| format!("{ip}: {}", outcome.describe()))
                .collect::<Vec<_>>()
                .join("; ");
            (format!("{}:{}", self.hostname, self.port), reasons)
        };
        let error_type = self.error_type();
        TlsError::TargetUnreachable {
            target,
            reason,
            timed_out: error_type == ErrorType::Timeout,
            handshake_failed: error_type == ErrorType::TlsHandshakeFailed,
        }
    }

    /// Probe-status classification: a single failure kind shared by every
    /// address keeps its specific type, a mix is a generic network error.
    /// Every address accepting the connection, with one at least answering
    /// something other than a handshake, is a handshake failure.
    pub(crate) fn error_type(&self) -> ErrorType {
        let all = |wanted: fn(&TcpOutcome) -> bool| self.outcomes.iter().all(|(_, o)| wanted(o));
        if all(TcpOutcome::timed_out) {
            ErrorType::Timeout
        } else if all(TcpOutcome::tcp_connected) {
            ErrorType::TlsHandshakeFailed
        } else if all(|outcome| *outcome == TcpOutcome::Refused) {
            ErrorType::ConnectionRefused
        } else {
            ErrorType::NetworkError
        }
    }
}

/// What [`probe_reachability`] found about a target it did not refuse.
#[derive(Debug, Default)]
pub(crate) struct Reachability {
    /// Addresses of a wholly unreachable family, removed from the target.
    pub(crate) dropped: Vec<IpAddr>,
    /// Why each dropped address failed, in the order of `dropped`
    /// ("connection timed out", "connection failed: ...").
    pub(crate) dropped_reasons: Vec<String>,
    /// Remaining addresses that failed the [`ReachabilityGate::AnyAddress`]
    /// probe while another answered, each with the error a scan of that
    /// address alone reports. A multi-IP scan records them as failed instead
    /// of probing them again: a silent address cost the connect or reply
    /// timeout twice, once here and once in its own per-address scan.
    pub(crate) unanswered: Vec<(IpAddr, String)>,
}

/// Probe the target's addresses with one TCP connect each.
///
/// Drops an address family that is entirely unreachable while the other one
/// answers, returning the removed addresses (empty when nothing was removed).
/// With a gate other than [`ReachabilityGate::Off`], every target is probed
/// and `Err` is returned when the addresses the scan would use accept no
/// connection; with `Off` only targets that mix IPv4 and IPv6 are probed.
#[cfg(test)]
pub(crate) async fn assess_tcp_reachability(
    target: &mut Target,
    connect_timeout: Duration,
    gate: ReachabilityGate,
    probe: Option<&HandshakeProbe>,
) -> Result<Vec<IpAddr>, Unreachable> {
    probe_reachability(target, connect_timeout, gate, probe)
        .await
        .map(|reachability| reachability.dropped)
}

/// [`assess_tcp_reachability`], also reporting which remaining addresses
/// failed the gate (see [`Reachability::unanswered`]).
pub(crate) async fn probe_reachability(
    target: &mut Target,
    connect_timeout: Duration,
    gate: ReachabilityGate,
    probe: Option<&HandshakeProbe>,
) -> Result<Reachability, Unreachable> {
    let has_v4 = target.ip_addresses.iter().any(IpAddr::is_ipv4);
    let has_v6 = target.ip_addresses.iter().any(IpAddr::is_ipv6);
    let mixed_families =
        has_v4 && has_v6 && crate::utils::network_runtime::current_proxy().is_none();
    if !mixed_families && !gate.requires_probe() {
        return Ok(Reachability::default());
    }

    let started = Instant::now();
    // Only the gate refuses targets, so only the gate needs the handshake.
    let probe = probe.filter(|_| gate.requires_probe());
    // Behind `socks5h://` every connection asks the proxy for the hostname,
    // so probing each resolved address would reach the same proxy-chosen
    // address once per address: probe the name once.
    let by_name = crate::utils::network_runtime::current_proxy()
        .is_some_and(|proxy| proxy.sends_target_by_name());
    let probed = if by_name {
        let mut by_name_target = target.clone();
        by_name_target.ip_addresses.truncate(1);
        probe_addresses(&by_name_target, connect_timeout, probe).await
    } else {
        probe_addresses(target, connect_timeout, probe).await
    };
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    if gate.requires_probe() && !probed.iter().any(|(_, o)| *o == TcpOutcome::Connected) {
        let unreachable = Unreachable {
            hostname: target.hostname.clone(),
            port: target.port,
            outcomes: probed,
            reachable_elsewhere: Vec::new(),
            by_name,
        };
        #[rustfmt::skip]
        tracing::warn!(event_name = "scan.target.unreachable", operation = "tcp_reachability", address_count = unreachable.outcomes.len(), error_type = ?unreachable.error_type(), duration_ms, outcome = "unreachable", "No resolved address accepted a connection and answered the handshake probe; scan not started");
        return Err(unreachable);
    }
    let dropped = if mixed_families {
        drop_unreachable_family(target, &probed, duration_ms)
    } else {
        Vec::new()
    };
    let (dropped, dropped_reasons) = dropped
        .into_iter()
        .map(|(ip, outcome)| (ip, outcome.describe()))
        .unzip();
    if gate == ReachabilityGate::FirstAddress {
        check_first_address(target, &probed, duration_ms)?;
    }
    let unanswered = if gate == ReachabilityGate::AnyAddress && !by_name {
        unanswered_addresses(target, probed)
    } else {
        Vec::new()
    };
    Ok(Reachability {
        dropped,
        dropped_reasons,
        unanswered,
    })
}

/// Addresses still in `target` whose probe failed, with the error a scan of
/// that address alone would return.
fn unanswered_addresses(
    target: &Target,
    probed: Vec<(IpAddr, TcpOutcome)>,
) -> Vec<(IpAddr, String)> {
    probed
        .into_iter()
        .filter(|(ip, outcome)| {
            *outcome != TcpOutcome::Connected && target.ip_addresses.contains(ip)
        })
        .map(|(ip, outcome)| {
            let alone = Unreachable {
                hostname: target.hostname.clone(),
                port: target.port,
                outcomes: vec![(ip, outcome)],
                reachable_elsewhere: Vec::new(),
                by_name: false,
            };
            (ip, alone.to_error().to_string())
        })
        .collect()
}

async fn probe_addresses(
    target: &Target,
    connect_timeout: Duration,
    probe: Option<&HandshakeProbe>,
) -> Vec<(IpAddr, TcpOutcome)> {
    let port = target.port;
    futures::future::join_all(target.ip_addresses.iter().map(|ip| async move {
        (
            *ip,
            tcp_connect(SocketAddr::new(*ip, port), connect_timeout, probe).await,
        )
    }))
    .await
}

/// Drop an address family none of whose addresses is reached (accepts or
/// refuses a TCP connection) while the other family has a reachable address,
/// returning the removed
/// addresses. Only targets that mix IPv4 and IPv6 are probed, and the target
/// is never refused: callers that check every address (the certificate
/// monitor) report per-address failures themselves. Only the monitor uses it.
#[cfg(feature = "monitoring")]
pub(crate) async fn drop_unreachable_address_family(
    target: &mut Target,
    connect_timeout: Duration,
) -> Vec<IpAddr> {
    let has_v4 = target.ip_addresses.iter().any(IpAddr::is_ipv4);
    let has_v6 = target.ip_addresses.iter().any(IpAddr::is_ipv6);
    if !(has_v4 && has_v6) {
        return Vec::new();
    }
    let started = Instant::now();
    let probed = probe_addresses(target, connect_timeout, None).await;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    drop_unreachable_family(target, &probed, duration_ms)
        .into_iter()
        .map(|(ip, _)| ip)
        .collect()
}

/// `--first-ip-only` scans `target.ip_addresses[0]` (after any family drop):
/// another address answering the gate does not make that one reachable, so
/// the scan is refused rather than run against timeouts on the first one.
fn check_first_address(
    target: &Target,
    probed: &[(IpAddr, TcpOutcome)],
    duration_ms: u64,
) -> Result<(), Unreachable> {
    let first_failure = probed
        .iter()
        .find(|(ip, _)| target.ip_addresses.first() == Some(ip))
        .filter(|(_, outcome)| *outcome != TcpOutcome::Connected);
    let Some((first, outcome)) = first_failure.cloned() else {
        return Ok(());
    };
    let unreachable = Unreachable {
        hostname: target.hostname.clone(),
        port: target.port,
        outcomes: vec![(first, outcome)],
        reachable_elsewhere: probed
            .iter()
            .filter(|(_, outcome)| *outcome == TcpOutcome::Connected)
            .map(|(ip, _)| *ip)
            .collect(),
        by_name: false,
    };
    #[rustfmt::skip]
    tracing::warn!(event_name = "scan.target.first_address_unreachable", operation = "tcp_reachability", reachable_address_count = unreachable.reachable_elsewhere.len(), error_type = ?unreachable.error_type(), duration_ms, outcome = "unreachable", "First resolved address did not accept a connection and answer the handshake probe; --first-ip-only scan not started");
    Err(unreachable)
}

fn drop_unreachable_family(
    target: &mut Target,
    probed: &[(IpAddr, TcpOutcome)],
    duration_ms: u64,
) -> Vec<(IpAddr, TcpOutcome)> {
    let family = |ipv6: bool, wanted: fn(&TcpOutcome) -> bool| {
        probed
            .iter()
            .any(|(ip, outcome)| ip.is_ipv6() == ipv6 && wanted(outcome))
    };
    // A family is dropped only when nothing in it answered at all; one that
    // only refuses is routable, and its addresses stay as failed endpoints.
    let dropped_ipv6 = match (
        family(false, TcpOutcome::tcp_connected),
        family(true, TcpOutcome::tcp_connected),
    ) {
        (true, false) if !family(true, TcpOutcome::reached) => true,
        (false, true) if !family(false, TcpOutcome::reached) => false,
        _ => return Vec::new(),
    };
    target
        .ip_addresses
        .retain(|ip| ip.is_ipv6() != dropped_ipv6);
    // Every address was probed: only targets mixing both families get here.
    let dropped: Vec<(IpAddr, TcpOutcome)> = probed
        .iter()
        .filter(|(ip, _)| ip.is_ipv6() == dropped_ipv6)
        .cloned()
        .collect();

    let dropped_family = if dropped_ipv6 { "ipv6" } else { "ipv4" };
    #[rustfmt::skip]
    tracing::warn!(event_name = "scan.address_family.unreachable", operation = "address_family_reachability", dropped_family, dropped_address_count = dropped.len(), remaining_address_count = target.ip_addresses.len(), duration_ms, outcome = "dropped", "Address family accepted no connection from this host; scanning remaining addresses");
    dropped
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn target(port: u16, ips: &[&str]) -> Target {
        Target::with_ips(
            "dual.example".to_string(),
            port,
            ips.iter().map(|ip| ip.parse().unwrap()).collect(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn single_family_targets_are_not_probed() {
        let mut only_v4 = target(9, &["127.0.0.1", "127.0.0.2"]);
        let dropped = assess_tcp_reachability(
            &mut only_v4,
            Duration::from_millis(50),
            ReachabilityGate::Off,
            None,
        )
        .await
        .unwrap();
        assert!(dropped.is_empty());
        assert_eq!(only_v4.ip_addresses.len(), 2);
    }

    #[tokio::test]
    async fn unreachable_ipv6_family_is_dropped_when_ipv4_answers() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        // 100::/64 is the IPv6 discard-only prefix (RFC 6666): never reachable.
        let mut dual = target(port, &["100::1", "127.0.0.1"]);

        let dropped = assess_tcp_reachability(
            &mut dual,
            Duration::from_millis(200),
            ReachabilityGate::Off,
            None,
        )
        .await
        .unwrap();

        assert_eq!(dropped, vec!["100::1".parse::<IpAddr>().unwrap()]);
        assert_eq!(
            dual.ip_addresses,
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn a_family_that_refuses_is_kept_as_failed_addresses() {
        let Ok(v6) = TcpListener::bind(("::1", 0)) else {
            return; // host without IPv6 loopback
        };
        let port = v6.local_addr().unwrap().port();
        drop(v6); // nothing listens on [::1]:port: the connect is refused
        let Ok(_v4) = TcpListener::bind(("127.0.0.1", port)) else {
            return; // port taken on IPv4 meanwhile
        };
        let mut dual = target(port, &["::1", "127.0.0.1"]);

        // The refusal shows IPv6 is routable: ::1 is a real endpoint whose
        // service is down, so it is scanned (and fails), not skipped.
        let reachability = probe_reachability(
            &mut dual,
            crate::utils::test_support::refusal_timeout(Duration::from_millis(500)),
            ReachabilityGate::AnyAddress,
            None,
        )
        .await
        .unwrap();

        assert!(reachability.dropped.is_empty());
        assert_eq!(dual.ip_addresses.len(), 2);
        assert_eq!(
            reachability.unanswered,
            vec![(
                "::1".parse::<IpAddr>().unwrap(),
                format!("cannot connect to dual.example:{port} (::1: connection refused)")
            )]
        );

        // Refused next to unroutable in the same family: still reached.
        let mut mixed = target(port, &["::1", "100::1", "127.0.0.1"]);
        let reachability = probe_reachability(
            &mut mixed,
            crate::utils::test_support::refusal_timeout(Duration::from_millis(200)),
            ReachabilityGate::Off,
            None,
        )
        .await
        .unwrap();
        assert!(reachability.dropped.is_empty());
        assert_eq!(mixed.ip_addresses.len(), 3);

        // The same holds when IPv4 is the family that only refuses.
        let Ok(v6) = TcpListener::bind(("::1", 0)) else {
            return;
        };
        let v6_port = v6.local_addr().unwrap().port();
        let mut v4_refused = target(v6_port, &["127.0.0.1", "::1"]);
        if TcpListener::bind(("127.0.0.1", v6_port)).is_err() {
            return; // something listens on IPv4 at that port
        }
        let reachability = probe_reachability(
            &mut v4_refused,
            crate::utils::test_support::refusal_timeout(Duration::from_millis(500)),
            ReachabilityGate::Off,
            None,
        )
        .await
        .unwrap();
        assert!(reachability.dropped.is_empty());
        assert_eq!(v4_refused.ip_addresses.len(), 2);
    }

    #[cfg(feature = "monitoring")]
    #[tokio::test]
    async fn ungated_family_drop_probes_only_mixed_targets() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut dual = target(port, &["100::1", "127.0.0.1"]);
        let dropped = drop_unreachable_address_family(&mut dual, Duration::from_millis(200)).await;
        assert_eq!(dropped, vec!["100::1".parse::<IpAddr>().unwrap()]);
        assert_eq!(
            dual.ip_addresses,
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
        );

        // A single-family target is left alone, even when it is unreachable.
        let mut only_v6 = target(port, &["100::1"]);
        let dropped =
            drop_unreachable_address_family(&mut only_v6, Duration::from_millis(50)).await;
        assert!(dropped.is_empty());
        assert_eq!(only_v6.ip_addresses.len(), 1);
    }

    #[tokio::test]
    async fn unreachable_ipv4_family_is_dropped_when_ipv6_answers() {
        let Ok(listener) = TcpListener::bind(("::1", 0)) else {
            return; // host without IPv6 loopback
        };
        let port = listener.local_addr().unwrap().port();
        // 192.0.2.0/24 (TEST-NET-1) is never routed.
        let mut dual = target(port, &["192.0.2.1", "::1"]);

        let dropped = assess_tcp_reachability(
            &mut dual,
            Duration::from_millis(200),
            ReachabilityGate::Off,
            None,
        )
        .await
        .unwrap();

        assert_eq!(dropped, vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(dual.ip_addresses, vec!["::1".parse::<IpAddr>().unwrap()]);
    }

    #[tokio::test]
    async fn both_families_kept_when_neither_or_both_answer() {
        // Neither family reachable: keep everything so the scan reports the outage.
        let mut neither = target(9, &["100::1", "192.0.2.1"]);
        let dropped = assess_tcp_reachability(
            &mut neither,
            Duration::from_millis(100),
            ReachabilityGate::Off,
            None,
        )
        .await
        .unwrap();
        assert!(dropped.is_empty());
        assert_eq!(neither.ip_addresses.len(), 2);

        let Ok(v6) = TcpListener::bind(("::1", 0)) else {
            return;
        };
        let port = v6.local_addr().unwrap().port();
        let _v4 = TcpListener::bind(("127.0.0.1", port)).unwrap();
        let mut both = target(port, &["127.0.0.1", "::1"]);
        let dropped = assess_tcp_reachability(
            &mut both,
            Duration::from_millis(200),
            ReachabilityGate::Off,
            None,
        )
        .await
        .unwrap();
        assert!(dropped.is_empty());
        assert_eq!(both.ip_addresses.len(), 2);
    }
    fn closed_port() -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn gate_rejects_a_single_literal_address_that_times_out() {
        // 192.0.2.0/24 (TEST-NET-1) is never routed, so the connect times out.
        let mut unroutable = Target::with_ips(
            "192.0.2.1".to_string(),
            443,
            vec!["192.0.2.1".parse().unwrap()],
        )
        .unwrap();

        let unreachable = assess_tcp_reachability(
            &mut unroutable,
            Duration::from_millis(100),
            ReachabilityGate::AnyAddress,
            None,
        )
        .await
        .unwrap_err();

        assert_eq!(unreachable.error_type(), ErrorType::Timeout);
        let error = unreachable.to_error();
        assert_eq!(error.observability_code(), "target_unreachable");
        assert_eq!(
            error.to_string(),
            "cannot connect to 192.0.2.1:443 (connection timed out)"
        );
        assert!(matches!(
            error,
            TlsError::TargetUnreachable {
                timed_out: true,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn gate_rejects_a_hostname_whose_addresses_all_fail() {
        let port = closed_port();
        let mut refused = target(port, &["127.0.0.1"]);
        let unreachable = assess_tcp_reachability(
            &mut refused,
            crate::utils::test_support::refusal_timeout(Duration::from_millis(500)),
            ReachabilityGate::AnyAddress,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(unreachable.error_type(), ErrorType::ConnectionRefused);
        assert_eq!(
            unreachable.to_error().to_string(),
            format!("cannot connect to dual.example:{port} (127.0.0.1: connection refused)")
        );
        assert!(matches!(
            unreachable.to_error(),
            TlsError::TargetUnreachable {
                timed_out: false,
                ..
            }
        ));

        let mut mixed = target(port, &["127.0.0.1", "192.0.2.1"]);
        let unreachable = assess_tcp_reachability(
            &mut mixed,
            crate::utils::test_support::refusal_timeout(Duration::from_millis(100)),
            ReachabilityGate::AnyAddress,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(unreachable.error_type(), ErrorType::NetworkError);
        assert_eq!(
            unreachable.to_error().to_string(),
            format!(
                "cannot connect to dual.example:{port} (127.0.0.1: connection refused; 192.0.2.1: connection timed out)"
            )
        );
        // An address that refused answered, so the target as a whole did not time out.
        assert!(matches!(
            unreachable.to_error(),
            TlsError::TargetUnreachable {
                timed_out: false,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn gate_passes_when_one_address_accepts() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut one_alive = target(port, &["127.0.0.1", "192.0.2.1"]);

        let dropped = assess_tcp_reachability(
            &mut one_alive,
            Duration::from_millis(100),
            ReachabilityGate::AnyAddress,
            None,
        )
        .await
        .unwrap();

        // Same family: a partial outage is left to the per-address scans.
        assert!(dropped.is_empty());
        assert_eq!(one_alive.ip_addresses.len(), 2);
    }

    #[tokio::test]
    async fn any_address_gate_reports_the_addresses_that_failed() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let one_alive = target(port, &["127.0.0.1", "192.0.2.1"]);

        let mut any = one_alive.clone();
        let reachability = probe_reachability(
            &mut any,
            Duration::from_millis(100),
            ReachabilityGate::AnyAddress,
            None,
        )
        .await
        .unwrap();
        assert!(reachability.dropped.is_empty());
        assert_eq!(
            reachability.unanswered,
            vec![(
                "192.0.2.1".parse().unwrap(),
                format!("cannot connect to dual.example:{port} (192.0.2.1: connection timed out)")
            )]
        );

        // --first-ip-only scans only the first address; nothing to skip.
        let mut first = one_alive.clone();
        let reachability = probe_reachability(
            &mut first,
            Duration::from_millis(100),
            ReachabilityGate::FirstAddress,
            None,
        )
        .await
        .unwrap();
        assert!(reachability.unanswered.is_empty());

        // An address of a dropped family is not reported again.
        let mut dual = target(port, &["127.0.0.1", "::1"]);
        let reachability = probe_reachability(
            &mut dual,
            Duration::from_millis(200),
            ReachabilityGate::AnyAddress,
            None,
        )
        .await
        .unwrap();
        if reachability.dropped.is_empty() {
            return; // something listens on [::1]:port on this host
        }
        assert!(reachability.unanswered.is_empty());
    }

    #[tokio::test]
    async fn first_address_gate_refuses_a_dead_first_address() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        // 127.0.0.2 has no listener: refused on Linux, unrouted (timeout) on macOS.
        let mut dead_first = target(port, &["127.0.0.2", "127.0.0.1"]);

        // Any-address gate: the live second address lets the scan start.
        let mut any = dead_first.clone();
        assess_tcp_reachability(
            &mut any,
            Duration::from_millis(200),
            ReachabilityGate::AnyAddress,
            None,
        )
        .await
        .unwrap();

        let unreachable = assess_tcp_reachability(
            &mut dead_first,
            Duration::from_millis(200),
            ReachabilityGate::FirstAddress,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(unreachable.outcomes.len(), 1);
        assert_eq!(
            unreachable.outcomes[0].0,
            "127.0.0.2".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            unreachable.reachable_elsewhere,
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
        );
        let message = unreachable.to_error().to_string();
        assert!(message.starts_with(&format!("cannot connect to 127.0.0.2:{port} (")));
        assert!(message.contains(
            "--first-ip-only scans only the first resolved address of dual.example, other addresses accept connections: 127.0.0.1; pin one with --ip or drop --first-ip-only)"
        ));
        assert_eq!(
            unreachable.to_error().observability_code(),
            "target_unreachable"
        );
        let first_timed_out = unreachable.outcomes[0].1 == TcpOutcome::TimedOut;
        assert!(matches!(
            unreachable.to_error(),
            TlsError::TargetUnreachable { timed_out, .. } if timed_out == first_timed_out
        ));
    }

    #[tokio::test]
    async fn first_address_gate_passes_a_live_first_address() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut live_first = target(port, &["127.0.0.1", "127.0.0.2"]);
        let dropped = assess_tcp_reachability(
            &mut live_first,
            Duration::from_millis(200),
            ReachabilityGate::FirstAddress,
            None,
        )
        .await
        .unwrap();
        assert!(dropped.is_empty());
        assert_eq!(live_first.ip_addresses.len(), 2);

        // The first address of an unreachable family is dropped first, so the
        // scan uses the first address of the family that answers.
        let mut v6_first = target(port, &["100::1", "127.0.0.1"]);
        let dropped = assess_tcp_reachability(
            &mut v6_first,
            Duration::from_millis(200),
            ReachabilityGate::FirstAddress,
            None,
        )
        .await
        .unwrap();
        assert_eq!(dropped, vec!["100::1".parse::<IpAddr>().unwrap()]);
        assert_eq!(
            v6_first.ip_addresses,
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
        );
    }

    fn probe(starttls: Option<StarttlsUpgrade>) -> HandshakeProbe {
        HandshakeProbe::new(Some("dual.example"), starttls, Duration::from_millis(300)).unwrap()
    }

    /// Accepts every connection and closes it at once: a reply to the probe.
    fn closing_listener() -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                drop(stream);
            }
        });
        port
    }

    /// A target that still answers the probe passes the recheck; one whose
    /// port was closed mid-scan fails it with a WARN event naming the reason.
    #[tokio::test]
    async fn recheck_fails_only_when_the_target_stopped_answering() {
        let answering = target(closing_listener(), &["127.0.0.1"]);
        recheck_first_address(
            &answering,
            crate::utils::test_support::refusal_timeout(Duration::from_millis(300)),
            &probe(None),
        )
        .await
        .expect("a close answers the probe");

        let closed = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        let error = recheck_first_address(
            &target(port, &["127.0.0.1"]),
            crate::utils::test_support::refusal_timeout(Duration::from_millis(300)),
            &probe(None),
        )
        .await
        .expect_err("a refused connect means the target stopped answering");
        drop(guard);
        assert_eq!(
            error.to_string(),
            format!(
                "cannot connect to 127.0.0.1:{port} (the target stopped answering during the scan: connection refused)"
            )
        );
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let event = logs
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|event| event["fields"]["event_name"] == "scan.target.stopped_answering")
            .unwrap_or_else(|| panic!("stopped answering not logged: {logs}"));
        assert_eq!(event["level"], "WARN");
        assert_eq!(event["fields"]["reason"], "connection refused");
        assert_eq!(event["fields"]["outcome"], "unreachable");
    }

    /// A target that answered the gate as a TLS service and then went
    /// silent, or began answering with something else, stopped answering:
    /// the recheck does not call the port no TLS service.
    #[tokio::test]
    async fn a_recheck_does_not_call_a_target_that_went_silent_no_tls_service() {
        let silent = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let silent_port = silent.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in silent.incoming() {
                held.push(stream);
            }
        });
        let garbled = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let garbled_port = garbled.local_addr().unwrap().port();
        std::thread::spawn(move || {
            // Each connection is held open after the reply: closing one with
            // the rest of the hello unread resets it (Winsock), and a reset
            // can reach the client before the reply does.
            let mut held = Vec::new();
            for stream in garbled.incoming() {
                let mut stream = stream.unwrap();
                let mut hello = [0u8; 16];
                let _ = std::io::Read::read(&mut stream, &mut hello);
                let _ = std::io::Write::write_all(&mut stream, b"HTTP/1.1 400 Bad\r\n\r\n");
                held.push(stream);
            }
        });
        for (port, reason) in [
            (
                silent_port,
                "connection accepted, but no reply to a TLS ClientHello",
            ),
            (
                garbled_port,
                "connection accepted, but the reply to a TLS ClientHello is not TLS/SSL (\"HTTP/1.1 400 Bad\")",
            ),
        ] {
            let error = recheck_first_address(
                &target(port, &["127.0.0.1"]),
                Duration::from_millis(300),
                &probe(None),
            )
            .await
            .expect_err("the target stopped answering");
            assert_eq!(
                error.to_string(),
                format!(
                    "cannot connect to 127.0.0.1:{port} (the target stopped answering during the scan: {reason})"
                )
            );
        }
    }

    /// A connection refused after the backend took connections of the scan
    /// may be its limiter refusing SYNs past a connection rate: the recheck
    /// connects again after the shared cooldown, as every other connection
    /// of the scan does, before it reports a target that stopped answering.
    #[tokio::test]
    async fn recheck_retries_a_refusal_from_a_backend_that_took_connections() {
        let closed = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let limited = target(port, &["127.0.0.1"]);
        let addr = crate::utils::target_addrs::first_socket_addr(&limited).unwrap();
        let pacer = crate::utils::test_support::fast_backend_pacer(addr);
        pacer.connection_opened();
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        recheck_first_address(
            &limited,
            crate::utils::test_support::refusal_timeout(Duration::from_millis(300)),
            &probe(None),
        )
        .await
        .expect_err("a port that keeps refusing stopped answering");
        drop(guard);
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        assert!(
            logs.lines()
                .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                .any(|event| event["fields"]["event_name"] == "backend.reset.retry"),
            "refusal not retried: {logs}"
        );
    }

    /// A server serving its connections one at a time: it reads each until
    /// a ClientHello arrives (answered with an alert) or the client closes,
    /// as OpenSSL `s_server` blocks reading an idle connection's hello.
    /// `concurrent` serves each connection on its own thread instead;
    /// `silent` never answers.
    fn hello_listener(concurrent: bool, silent: bool) -> u16 {
        use std::io::{Read, Write};
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut serve = move || {
                    let mut hello = [0u8; 512];
                    if stream.read(&mut hello).unwrap_or(0) > 0 && !silent {
                        let _ = stream.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
                    }
                    // Held until the client closes.
                    let _ = stream.read(&mut hello);
                };
                if concurrent {
                    std::thread::spawn(serve);
                } else {
                    serve();
                }
            }
        });
        port
    }

    /// Regression (`--full` against a single-threaded OpenSSL 1.0.2
    /// `s_server`): the tests' probes queued behind each other's idle
    /// connections and timed out, while every recheck was answered at once,
    /// so the server was never found to serve one connection at a time. A
    /// handshake that waits for an idle connection of the scan, and is
    /// answered once it closes, shows it: the backend is paced, once.
    #[tokio::test]
    async fn a_handshake_waiting_for_an_idle_connection_shows_a_serial_server() {
        let serial = target(hello_listener(false, false), &["127.0.0.1"]);
        let addr = crate::utils::target_addrs::first_socket_addr(&serial).unwrap();
        let (pacer, _) = crate::utils::backend_pacer::share(&[addr]);
        let connect_timeout = Duration::from_secs(5);
        assert!(
            !serves_one_connection_at_a_time(&serial, connect_timeout, &probe(None))
                .await
                .unwrap(),
            "no handshake time measured yet"
        );
        pacer.handshake_answered(addr, Duration::from_millis(5), pacer.opened());
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        assert!(
            serves_one_connection_at_a_time(&serial, connect_timeout, &probe(None))
                .await
                .unwrap()
        );
        drop(guard);
        assert_eq!(pacer.service_epoch(), 1);
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let event = logs
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|event| event["fields"]["event_name"] == "scan.target.serial_check")
            .unwrap_or_else(|| panic!("serial check not logged: {logs}"));
        assert_eq!(event["level"], "DEBUG");
        assert_eq!(event["fields"]["serial"], true);
        assert_eq!(event["fields"]["answered_beside_idle_connection"], false);
        assert!(
            !serves_one_connection_at_a_time(&serial, connect_timeout, &probe(None))
                .await
                .unwrap(),
            "already paced: not checked again"
        );
    }

    /// A server that answers beside the idle connection, one that answers
    /// neither, a port that refuses and a target without a backend pacer
    /// are no serial server.
    #[tokio::test]
    async fn only_a_handshake_held_up_by_the_idle_connection_shows_a_serial_server() {
        let connect_timeout = Duration::from_secs(5);
        let closed = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        for port in [
            hello_listener(true, false),
            hello_listener(false, true),
            closed_port,
        ] {
            let server = target(port, &["127.0.0.1"]);
            let addr = crate::utils::target_addrs::first_socket_addr(&server).unwrap();
            let (pacer, _) = crate::utils::backend_pacer::share(&[addr]);
            pacer.handshake_answered(addr, Duration::from_millis(5), 0);
            assert!(
                !serves_one_connection_at_a_time(&server, connect_timeout, &probe(None))
                    .await
                    .unwrap()
            );
            assert_eq!(pacer.service_epoch(), 0);
        }
        let unpaced = target(hello_listener(false, false), &["127.0.0.1"]);
        assert!(
            !serves_one_connection_at_a_time(&unpaced, connect_timeout, &probe(None))
                .await
                .unwrap()
        );
    }

    /// A PostgreSQL server serving its connections one at a time: the
    /// client speaks first (an 8-byte SSLRequest, answered `S`), then the
    /// ClientHello is answered with an alert; each connection is held until
    /// the client closes, as a single-threaded server blocks reading it.
    fn serial_postgres_listener() -> u16 {
        use std::io::{Read, Write};
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut request = [0u8; 8];
                if stream.read_exact(&mut request).is_ok() && stream.write_all(b"S").is_ok() {
                    let mut hello = [0u8; 512];
                    if stream.read(&mut hello).unwrap_or(0) > 0 {
                        let _ = stream.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
                    }
                    let _ = stream.read(&mut hello);
                }
            }
        });
        port
    }

    /// Regression: the check only read for a STARTTLS greeting, so a
    /// protocol whose client speaks first (PostgreSQL, LDAP, XMPP) got no
    /// answer beside the idle connection nor after it, and a serial server
    /// was never found (two windows spent for nothing). The check now runs
    /// the STARTTLS dialogue and the ClientHello, as a handshake does.
    #[tokio::test]
    async fn a_client_first_starttls_server_serving_one_connection_at_a_time_is_found() {
        let server = target(serial_postgres_listener(), &["127.0.0.1"]);
        let addr = crate::utils::target_addrs::first_socket_addr(&server).unwrap();
        let (pacer, _) = crate::utils::backend_pacer::share(&[addr]);
        pacer.handshake_answered(addr, Duration::from_millis(5), 0);
        let postgres = probe(Some(StarttlsUpgrade {
            protocol: crate::starttls::StarttlsProtocol::POSTGRES,
            hostname: "dual.example".to_string(),
            server_mode: false,
        }));
        assert!(
            serves_one_connection_at_a_time(&server, Duration::from_secs(5), &postgres)
                .await
                .unwrap()
        );
        assert_eq!(pacer.service_epoch(), 1);
    }

    /// A server that serves one connection at a time: it answers each
    /// ClientHello with an alert record `delay` after reading it.
    fn slow_listener(delay: Duration) -> u16 {
        use std::io::{Read, Write};
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut hello = [0u8; 512];
                if stream.read(&mut hello).unwrap_or(0) > 0 {
                    std::thread::sleep(delay);
                    let _ = stream.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
                }
            }
        });
        port
    }

    /// Regression (a server whose first handshake took 2.5 s, then a few ms
    /// each): the gate's one reply became the server's quiet handshake time,
    /// so the cipher enumeration probed three suites at once instead of ten.
    /// A slow first reply is measured once more and the shorter one kept.
    #[tokio::test]
    async fn a_slow_first_handshake_is_measured_again() {
        use std::io::{Read, Write};
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for (served, mut stream) in listener.incoming().flatten().enumerate() {
                let mut hello = [0u8; 512];
                if stream.read(&mut hello).unwrap_or(0) > 0 {
                    if served == 0 {
                        std::thread::sleep(Duration::from_millis(1_200));
                    }
                    let _ = stream.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
                }
            }
        });
        let cold = target(port, &["127.0.0.1"]);
        let addr = crate::utils::target_addrs::first_socket_addr(&cold).unwrap();
        let (pacer, _) = crate::utils::backend_pacer::share(&[addr]);
        let probe =
            HandshakeProbe::new(Some("dual.example"), None, Duration::from_secs(5)).unwrap();
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        first_address_answers(&cold, Duration::from_secs(5), &probe)
            .await
            .expect("answers");
        drop(guard);
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let resampled = logs
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|event| event["fields"]["event_name"] == "scan.target.handshake_resampled")
            .unwrap_or_else(|| panic!("resample not logged: {logs}"));
        assert_eq!(resampled["level"], "DEBUG");
        assert!(
            pacer.handshakes_within(addr, Duration::from_secs(3)) >= 10,
            "quiet time is the fast second reply"
        );
        assert_eq!(pacer.service_epoch(), 0);
    }

    /// A slow first handshake whose resample cannot connect (the server
    /// closed its port after answering) keeps the first reply's verdict and
    /// measurement, and the failed resample is logged.
    #[tokio::test]
    async fn a_failed_resample_keeps_the_first_handshake() {
        use std::io::{Read, Write};
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut hello = [0u8; 512];
            if stream.read(&mut hello).unwrap_or(0) > 0 {
                std::thread::sleep(Duration::from_millis(1_200));
                // Closed before the reply: the resample's connect is refused.
                drop(listener);
                let _ = stream.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
            }
        });
        let cold = target(port, &["127.0.0.1"]);
        let addr = crate::utils::target_addrs::first_socket_addr(&cold).unwrap();
        let (pacer, _) = crate::utils::backend_pacer::share(&[addr]);
        let probe =
            HandshakeProbe::new(Some("closing.example"), None, Duration::from_secs(5)).unwrap();
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        first_address_answers(&cold, Duration::from_secs(5), &probe)
            .await
            .expect("the first handshake answered");
        drop(guard);
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let failed = logs
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|event| event["fields"]["event_name"] == "scan.target.handshake_resample_failed")
            .unwrap_or_else(|| panic!("failed resample not logged: {logs}"));
        assert_eq!(failed["level"], "DEBUG");
        assert_eq!(failed["fields"]["outcome"], "first_sample_kept");
        assert!(
            pacer.handshakes_within(addr, Duration::from_secs(3)) < 10,
            "quiet time is still the slow first reply"
        );
    }

    /// A server that serves one connection at a time still has the scan's
    /// connections queued ahead of the recheck: the recheck waits for them
    /// at the server's own handshake time each, so a slow server that
    /// answers once it served them did not stop answering; with nothing
    /// queued the recheck keeps its reply timeout. Each answer feeds the
    /// backend's handshake times.
    #[tokio::test]
    async fn recheck_waits_for_the_connections_queued_ahead_of_it() {
        let reply = Duration::from_millis(700);
        let slow = target(slow_listener(reply), &["127.0.0.1"]);
        let addr = crate::utils::target_addrs::first_socket_addr(&slow).unwrap();
        let (pacer, _) = crate::utils::backend_pacer::share(&[addr]);
        let connect_timeout = Duration::from_secs(5);
        recheck_first_address(&slow, connect_timeout, &probe(None))
            .await
            .expect_err("a reply slower than the reply timeout, with nothing queued");

        // The server's quiet handshake, then thirty connections opened since
        // (3.75 s of queue, well past the first recheck's own two
        // connections still queued at 700 ms each on a slow runner).
        pacer.handshake_answered(addr, Duration::from_millis(100), pacer.opened());
        for _ in 0..30 {
            pacer.connection_opened();
        }
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        recheck_first_address(&slow, connect_timeout, &probe(None))
            .await
            .expect("answered once the queued connections were served");
        drop(guard);
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let waited = logs
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|event| event["fields"]["event_name"] == "scan.target.recheck_waits_for_queue")
            .unwrap_or_else(|| panic!("queued wait not logged: {logs}"));
        assert_eq!(waited["level"], "DEBUG");
        assert!(waited["fields"]["queued_wait_ms"].as_u64().unwrap() > 1_000);
        // The answer reset the queue it waited for.
        assert!(pacer.queued_work(addr) < Duration::from_millis(200));
    }

    /// Accepts connections, counting them, and greets each as an SMTP server
    /// whose STARTTLS is refused.
    fn counting_smtp_listener() -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::Write;
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = accepted.clone();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                stream.write_all(b"220 mx.example ESMTP\r\n").unwrap();
            }
        });
        (port, accepted)
    }

    /// A backend that blocks this client answers it (with refusals), and
    /// the block is its own scan warning and incomplete phase: the recheck
    /// opens no connection to it and does not report a target that stopped
    /// answering. Without a block it still runs, at the backend's pace.
    #[tokio::test]
    async fn recheck_leaves_a_blocking_backend_alone() {
        let smtp = Some(StarttlsUpgrade {
            protocol: crate::starttls::StarttlsProtocol::SMTP,
            hostname: "dual.example".to_string(),
            server_mode: false,
        });
        let (port, accepted) = counting_smtp_listener();
        let blocked = target(port, &["127.0.0.1"]);
        let addr = crate::utils::target_addrs::first_socket_addr(&blocked).unwrap();
        let (pacer, _) = crate::utils::backend_pacer::share(&[addr]);
        pacer.set_sessions_blocked(true);
        recheck_first_address(&blocked, Duration::from_millis(300), &probe(smtp))
            .await
            .expect("a backend blocking this client did not stop answering");
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 0);

        let closed = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let gone = target(port, &["127.0.0.1"]);
        let addr = crate::utils::target_addrs::first_socket_addr(&gone).unwrap();
        let (_pacer, _) = crate::utils::backend_pacer::share(&[addr]);
        recheck_first_address(&gone, Duration::from_millis(300), &probe(None))
            .await
            .expect_err("an unblocked backend that refuses connections stopped answering");
    }

    #[tokio::test]
    async fn gate_refuses_a_target_that_accepts_tcp_but_never_answers_the_client_hello() {
        // The kernel completes the handshake from the backlog; nobody reads.
        let silent = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = silent.local_addr().unwrap().port();
        let mut hanging = target(port, &["127.0.0.1"]);

        let unreachable = assess_tcp_reachability(
            &mut hanging,
            Duration::from_millis(300),
            ReachabilityGate::AnyAddress,
            Some(&probe(None)),
        )
        .await
        .unwrap_err();
        assert_eq!(unreachable.outcomes[0].1, TcpOutcome::NoTlsReply);
        assert_eq!(unreachable.error_type(), ErrorType::Timeout);
        assert_eq!(
            unreachable.to_error().to_string(),
            format!(
                "cannot connect to dual.example:{port} (127.0.0.1: connection accepted, but no reply to a TLS ClientHello; not a TLS/SSL service?)"
            )
        );
        assert!(matches!(
            unreachable.to_error(),
            TlsError::TargetUnreachable {
                timed_out: true,
                ..
            }
        ));

        // Without the gate the probe is never sent.
        assess_tcp_reachability(
            &mut hanging,
            Duration::from_millis(300),
            ReachabilityGate::Off,
            Some(&probe(None)),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn gate_refuses_a_plain_text_service_answering_the_client_hello() {
        let port = replying_listener(b"HTTP/1.0 400 Bad request\r\n\r\n".to_vec());
        let mut plain_http = target(port, &["127.0.0.1"]);
        let unreachable = assess_tcp_reachability(
            &mut plain_http,
            Duration::from_millis(300),
            ReachabilityGate::AnyAddress,
            Some(&probe(None)),
        )
        .await
        .unwrap_err();
        assert_eq!(
            unreachable.outcomes[0].1,
            TcpOutcome::NotTls {
                reply: "HTTP/1.0 400 Bad".to_string(),
                starttls: None,
            }
        );
        // The service answered: it broke the handshake, it did not time out.
        assert_eq!(unreachable.error_type(), ErrorType::TlsHandshakeFailed);
        assert!(matches!(
            unreachable.to_error(),
            TlsError::TargetUnreachable {
                timed_out: false,
                handshake_failed: true,
                ..
            }
        ));
        assert!(
            unreachable
                .to_error()
                .to_string()
                .contains("the reply to a TLS ClientHello is not TLS/SSL (\"HTTP/1.0 400 Bad\"); not a TLS/SSL service"),
            "{}",
            unreachable.to_error()
        );

        // One address breaking the handshake while another accepts no
        // connection at all is neither a handshake failure nor a timeout.
        let mut mixed = target(port, &["127.0.0.1", "192.0.2.1"]);
        let unreachable = assess_tcp_reachability(
            &mut mixed,
            Duration::from_millis(300),
            ReachabilityGate::AnyAddress,
            Some(&probe(None)),
        )
        .await
        .unwrap_err();
        assert_eq!(unreachable.error_type(), ErrorType::NetworkError);
        assert!(matches!(
            unreachable.to_error(),
            TlsError::TargetUnreachable {
                timed_out: false,
                handshake_failed: false,
                ..
            }
        ));

        // A TLS alert and an SSLv2 record are TLS/SSL replies.
        for reply in [
            &b"\x15\x03\x03\x00\x02\x02\x28"[..],
            &b"\x80\x03\x00\x00\x01"[..],
        ] {
            let mut tls = target(replying_listener(reply.to_vec()), &["127.0.0.1"]);
            assess_tcp_reachability(
                &mut tls,
                Duration::from_millis(300),
                ReachabilityGate::AnyAddress,
                Some(&probe(None)),
            )
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn gate_passes_a_target_that_answers_the_client_hello_in_any_way() {
        let port = closing_listener();
        let mut answering = target(port, &["127.0.0.1"]);
        assess_tcp_reachability(
            &mut answering,
            Duration::from_millis(300),
            ReachabilityGate::AnyAddress,
            Some(&probe(None)),
        )
        .await
        .unwrap();

        // A silent first address fails --first-ip-only even though another
        // address answers; the any-address gate scans the live one.
        let silent = TcpListener::bind(("127.0.0.2", port));
        let Ok(_silent) = silent else {
            return; // 127.0.0.2 not bindable on this host
        };
        let mut silent_first = target(port, &["127.0.0.2", "127.0.0.1"]);
        assess_tcp_reachability(
            &mut silent_first.clone(),
            Duration::from_millis(300),
            ReachabilityGate::AnyAddress,
            Some(&probe(None)),
        )
        .await
        .unwrap();
        let unreachable = assess_tcp_reachability(
            &mut silent_first,
            Duration::from_millis(300),
            ReachabilityGate::FirstAddress,
            Some(&probe(None)),
        )
        .await
        .unwrap_err();
        assert_eq!(unreachable.outcomes[0].1, TcpOutcome::NoTlsReply);
        assert!(matches!(
            unreachable.to_error(),
            TlsError::TargetUnreachable {
                timed_out: true,
                ..
            }
        ));
    }

    /// An SSLv2-only server: an SSLv2 CLIENT-HELLO gets a SERVER-HELLO, while
    /// a TLS record header reads as an SSLv2 header announcing thousands of
    /// bytes, so the TLS ClientHello is never answered.
    fn sslv2_only_listener() -> u16 {
        use std::io::{Read, Write};
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut hello = [0u8; 1024];
                    if let Ok(read) = stream.read(&mut hello)
                        && read > 0
                        && hello[0] == 0x80
                    {
                        // SERVER-HELLO: no session hit, X.509, version 2.
                        stream
                            .write_all(&[
                                0x80, 0x0b, 0x04, 0x00, 0x01, 0x00, 0x02, 0, 0, 0, 0, 0, 0,
                            ])
                            .unwrap();
                    }
                    // Wait for the rest of the "record" until the client leaves.
                    while matches!(stream.read(&mut hello), Ok(read) if read > 0) {}
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn gate_passes_an_sslv2_only_server_that_ignores_the_tls_client_hello() {
        let port = sslv2_only_listener();
        let mut sslv2_only = target(port, &["127.0.0.1"]);
        assess_tcp_reachability(
            &mut sslv2_only,
            Duration::from_millis(300),
            ReachabilityGate::AnyAddress,
            Some(&probe(None)),
        )
        .await
        .expect("an SSLv2 reply shows a live SSL service");
    }

    #[tokio::test]
    async fn gate_keeps_the_tls_diagnosis_when_the_sslv2_retry_cannot_connect() {
        // Accept one connection and keep it silent, then stop listening: the
        // SSLv2 retry is refused.
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let accepted = listener.accept();
            drop(listener);
            held_tx.send(accepted).unwrap();
        });
        let mut once = target(port, &["127.0.0.1"]);
        let unreachable = assess_tcp_reachability(
            &mut once,
            Duration::from_millis(300),
            ReachabilityGate::AnyAddress,
            Some(&probe(None)),
        )
        .await
        .unwrap_err();
        assert_eq!(unreachable.outcomes[0].1, TcpOutcome::NoTlsReply);
        held_rx.recv().unwrap().unwrap();
    }

    #[tokio::test]
    async fn silent_family_is_not_dropped_as_unroutable() {
        let Ok(silent_v6) = TcpListener::bind(("::1", 0)) else {
            return; // host without IPv6 loopback
        };
        let port = silent_v6.local_addr().unwrap().port();
        let Ok(v4) = TcpListener::bind(("127.0.0.1", port)) else {
            return;
        };
        std::thread::spawn(move || {
            for stream in v4.incoming() {
                drop(stream);
            }
        });
        let mut dual = target(port, &["::1", "127.0.0.1"]);
        let dropped = assess_tcp_reachability(
            &mut dual,
            Duration::from_millis(300),
            ReachabilityGate::AnyAddress,
            Some(&probe(None)),
        )
        .await
        .unwrap();
        // ::1 accepts TCP: its silence is a per-address failure, not a route.
        assert!(dropped.is_empty());
        assert_eq!(dual.ip_addresses.len(), 2);
    }

    /// Answers every connection with `reply` after reading the request, then
    /// reads (and drops) whatever the client sends next.
    fn replying_listener(reply: Vec<u8>) -> u16 {
        use std::io::{Read, Write};
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut request = [0u8; 19];
                if stream.read_exact(&mut request).is_ok() && stream.write_all(&reply).is_ok() {
                    drop(stream.read(&mut [0u8; 512]));
                }
            }
        });
        port
    }

    #[tokio::test]
    async fn rdp_targets_that_fail_the_x224_negotiation_are_refused() {
        let rdp = StarttlsUpgrade {
            protocol: crate::starttls::StarttlsProtocol::RDP,
            hostname: "dual.example".to_string(),
            server_mode: false,
        };
        let confirm = |kind: u8, value: u8| {
            vec![
                0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0, 0, 0, 0, 0, kind, 0, 0x08, 0, value, 0, 0, 0,
            ]
        };
        let cases = [
            // A TLS server answering the TPKT bytes with a fatal alert.
            (
                vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x32],
                "TLS service, not RDP",
            ),
            // An RDP server that refuses TLS security names its reason.
            (confirm(0x03, 0x02), "SSL_NOT_ALLOWED_BY_SERVER"),
        ];
        for (reply, expected) in cases {
            let port = replying_listener(reply);
            let mut not_rdp = target(port, &["127.0.0.1"]);
            let unreachable = assess_tcp_reachability(
                &mut not_rdp,
                Duration::from_millis(300),
                ReachabilityGate::AnyAddress,
                Some(&probe(Some(rdp.clone()))),
            )
            .await
            .unwrap_err();
            assert!(matches!(
                &unreachable.outcomes[0].1,
                TcpOutcome::RdpNegotiationFailed(reason) if reason.contains(expected)
            ));
            assert!(unreachable.outcomes[0].1.tcp_connected());
            assert_eq!(unreachable.error_type(), ErrorType::TlsHandshakeFailed);
            let message = unreachable.to_error().to_string();
            assert!(
                message.contains("connection accepted, but the RDP negotiation failed")
                    && message.contains(expected),
                "{message}"
            );
        }

        // An RDP server selecting TLS security passes the gate.
        let port = replying_listener(confirm(0x02, 0x01));
        let mut real_rdp = target(port, &["127.0.0.1"]);
        assess_tcp_reachability(
            &mut real_rdp,
            Duration::from_millis(300),
            ReachabilityGate::AnyAddress,
            Some(&probe(Some(rdp))),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn starttls_targets_silent_before_the_greeting_are_refused() {
        let silent = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = silent.local_addr().unwrap().port();
        let smtp = StarttlsUpgrade {
            protocol: crate::starttls::StarttlsProtocol::SMTP,
            hostname: "dual.example".to_string(),
            server_mode: false,
        };
        let mut hanging = target(port, &["127.0.0.1"]);
        let unreachable = assess_tcp_reachability(
            &mut hanging,
            Duration::from_millis(300),
            ReachabilityGate::AnyAddress,
            Some(&probe(Some(smtp.clone()))),
        )
        .await
        .unwrap_err();
        assert_eq!(unreachable.outcomes[0].1, TcpOutcome::NoStarttlsReply);
        assert_eq!(unreachable.error_type(), ErrorType::Timeout);
        assert!(
            unreachable
                .to_error()
                .to_string()
                .contains("connection accepted, but no reply to the STARTTLS negotiation")
        );

        // A server that closes instead of greeting cannot be upgraded.
        let port = closing_listener();
        let mut refusing = target(port, &["127.0.0.1"]);
        let unreachable = assess_tcp_reachability(
            &mut refusing,
            Duration::from_millis(300),
            ReachabilityGate::AnyAddress,
            Some(&probe(Some(smtp))),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            unreachable.outcomes[0].1,
            TcpOutcome::StarttlsRefused(_)
        ));
        assert_eq!(unreachable.error_type(), ErrorType::TlsHandshakeFailed);
    }

    /// An SMTP server refusing service in its greeting (GMX answers `554`
    /// to clients without a matching PTR record) refuses the scan, naming
    /// the escaped reply, instead of a scan whose every verdict is
    /// inconclusive and which exits 0.
    #[tokio::test]
    async fn starttls_refusal_refuses_the_scan_with_the_reply() {
        use std::io::{Read, Write};
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .write_all(
                    b"554-gmx.net Service not available\r\n554 Bad DNS PTR resource record.\r\n",
                )
                .unwrap();
            drop(stream.read(&mut [0u8; 512]));
        });
        let smtp = StarttlsUpgrade {
            protocol: crate::starttls::StarttlsProtocol::SMTP,
            hostname: "dual.example".to_string(),
            server_mode: false,
        };
        let mut refusing = target(port, &["127.0.0.1"]);
        let unreachable = assess_tcp_reachability(
            &mut refusing,
            Duration::from_millis(300),
            ReachabilityGate::AnyAddress,
            Some(&probe(Some(smtp))),
        )
        .await
        .unwrap_err();
        let TlsError::TargetUnreachable {
            reason,
            handshake_failed,
            timed_out,
            ..
        } = unreachable.to_error()
        else {
            panic!("not a TargetUnreachable error");
        };
        assert!(handshake_failed);
        assert!(!timed_out);
        assert!(
            reason.starts_with(
                "127.0.0.1: connection accepted, but the STARTTLS negotiation failed: "
            ),
            "{reason}"
        );
        assert!(
            reason.contains("554-gmx.net Service not available\\r\\n554 Bad DNS PTR"),
            "{reason}"
        );
    }

    /// A plaintext mail, file-transfer, directory or database service
    /// refused by the gate is pointed at the `-t` protocol it speaks.
    #[test]
    fn non_tls_replies_suggest_the_starttls_protocol_they_look_like() {
        let flags = |reply: &[u8]| starttls_hint(reply).map(|hint| hint.flags);
        assert_eq!(
            flags(b"220 mx.example.com ESMTP Postfix\r\n"),
            Some("-t smtp")
        );
        assert_eq!(
            flags(b"220 mail.example.org Mail Server\r\n"),
            Some("-t smtp")
        );
        assert_eq!(flags(b"220 (vsFTPd 3.0.5)\r\n"), Some("-t ftp"));
        assert_eq!(flags(b"220 welcome\r\n"), Some("-t smtp or -t ftp"));
        assert_eq!(
            flags(b"* OK [CAPABILITY IMAP4rev1] ready\r\n"),
            Some("-t imap")
        );
        assert_eq!(flags(b"* PREAUTH ready\r\n"), Some("-t imap"));
        assert_eq!(flags(b"+OK Dovecot ready.\r\n"), Some("-t pop3"));
        assert_eq!(flags(b"220 mx.example.com LMTP ready\r\n"), Some("-t lmtp"));
        assert_eq!(
            flags(b"200 news.example.com InterNetNews server INN 2.7 ready\r\n"),
            Some("-t nntp")
        );
        assert_eq!(flags(b"201 news.example.com ready\r\n"), Some("-t nntp"));
        assert_eq!(
            flags(b"\"IMPLEMENTATION\" \"Dovecot Pigeonhole\"\r\n\"SIEVE\" \"fileinto\"\r\n"),
            Some("-t sieve")
        );
        assert_eq!(flags(b"\"SIEVE\" \"fileinto\"\r\n"), Some("-t sieve"));
        assert_eq!(
            flags(b":irc.example.net NOTICE * :*** Looking up your hostname...\r\n"),
            Some("-t irc")
        );
        assert_eq!(
            flags(b"NOTICE AUTH :*** Processing connection\r\n"),
            Some("-t irc")
        );
        assert_eq!(
            flags(b"ERROR :Closing link: (unknown@192.0.2.1)\r\n"),
            Some("-t irc")
        );
        assert_eq!(
            flags(b"<?xml version='1.0'?><stream:stream"),
            Some("-t xmpp")
        );
        assert_eq!(flags(b"<stream:error>"), Some("-t xmpp"));
        // Notice of Disconnection: LDAPMessage, messageID 0, extendedResp.
        assert_eq!(
            flags(&[0x30, 0x84, 0, 0, 0, 0x2a, 0x02, 0x01, 0x00, 0x78, 0x84]),
            Some("-t ldap")
        );
        // MySQL protocol-10 greeting: 3-byte length, sequence 0, version 10.
        assert_eq!(flags(b"J\0\0\0\x0a8.0.36\0"), Some("-t mysql"));
        for other in [
            &b"HTTP/1.0 400 Bad request\r\n"[..],
            b"SSH-2.0-OpenSSH_9.9\r\n",
            b":not irc\r\n",
            b"2000 records\r\n",
            &[0x30, 0x0c, 0x02, 0x01, 0x05],
            b"J\0\0",
        ] {
            assert_eq!(flags(other), None, "{}", other.escape_ascii());
        }
    }

    #[tokio::test]
    async fn gate_suggests_starttls_for_a_plaintext_greeting() {
        let port = replying_listener(b"220 mx.example.com ESMTP Postfix\r\n".to_vec());
        let mut smtp = target(port, &["127.0.0.1"]);
        let unreachable = assess_tcp_reachability(
            &mut smtp,
            Duration::from_millis(300),
            ReachabilityGate::AnyAddress,
            Some(&probe(None)),
        )
        .await
        .unwrap_err();
        // The quote stays short; the hint reads the whole greeting.
        assert_eq!(
            unreachable.to_error().to_string(),
            format!(
                "cannot connect to dual.example:{port} (127.0.0.1: connection accepted, but the reply to a TLS ClientHello is not TLS/SSL (\"220 mx.example.c\"); not a TLS/SSL service; it looks like a plaintext SMTP greeting, try -t smtp to scan TLS after STARTTLS)"
            )
        );
    }

    /// After a granted STARTTLS a plaintext reply is not a missing `-t`.
    #[tokio::test]
    async fn gate_does_not_suggest_starttls_after_a_starttls_upgrade() {
        use std::io::{Read, Write};
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 1024];
            stream.write_all(b"220 ready\r\n").unwrap();
            assert!(stream.read(&mut buffer).unwrap() > 0, "EHLO");
            stream
                .write_all(b"250-localhost\r\n250-STARTTLS\r\n250 OK\r\n")
                .unwrap();
            assert!(stream.read(&mut buffer).unwrap() > 0, "STARTTLS");
            stream.write_all(b"220 Ready to start TLS\r\n").unwrap();
            assert!(stream.read(&mut buffer).unwrap() > 0, "ClientHello");
            stream.write_all(b"220 still plaintext\r\n").unwrap();
            drop(stream.read(&mut buffer));
        });
        let smtp = StarttlsUpgrade {
            protocol: crate::starttls::StarttlsProtocol::SMTP,
            hostname: "dual.example".to_string(),
            server_mode: false,
        };
        let mut upgraded = target(port, &["127.0.0.1"]);
        let unreachable = assess_tcp_reachability(
            &mut upgraded,
            Duration::from_millis(300),
            ReachabilityGate::AnyAddress,
            Some(&probe(Some(smtp))),
        )
        .await
        .unwrap_err();
        assert_eq!(
            unreachable.outcomes[0].1,
            TcpOutcome::NotTls {
                reply: "220 still plaint".to_string(),
                starttls: None,
            }
        );
    }

    /// An SMTP server that answers its first STARTTLS with `454` (a session
    /// limit) and upgrades every later session at once, answering the
    /// ClientHello with an alert.
    fn refuse_once_smtp_listener() -> u16 {
        use std::io::{Read, Write};
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for (served, mut stream) in listener.incoming().flatten().enumerate() {
                let mut buffer = [0u8; 1024];
                let _ = stream.write_all(b"220 mx.example ESMTP\r\n");
                let _ = stream.read(&mut buffer);
                let _ = stream.write_all(b"250-mx.example\r\n250-STARTTLS\r\n250 OK\r\n");
                let _ = stream.read(&mut buffer);
                if served == 0 {
                    let _ = stream.write_all(b"454 4.7.0 TLS not available\r\n");
                    continue;
                }
                let _ = stream.write_all(b"220 Ready to start TLS\r\n");
                if stream.read(&mut buffer).unwrap_or(0) > 0 {
                    let _ = stream.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
                }
            }
        });
        port
    }

    /// A recheck whose STARTTLS session the server turned away waits for
    /// the pacer's cooldown and opens the session again; the wait is the
    /// pacer's, not the server's handshake time, so a fast server is not
    /// taken to serve one connection at a time.
    #[tokio::test]
    async fn a_refused_starttls_session_is_not_counted_as_handshake_time() {
        let smtp = Some(StarttlsUpgrade {
            protocol: crate::starttls::StarttlsProtocol::SMTP,
            hostname: "dual.example".to_string(),
            server_mode: false,
        });
        let fast = target(refuse_once_smtp_listener(), &["127.0.0.1"]);
        let addr = crate::utils::target_addrs::first_socket_addr(&fast).unwrap();
        let pacer = crate::utils::backend_pacer::ProbePacer::new(
            crate::utils::backend_pacer::RateLimitBackoff {
                cooldown: Duration::from_millis(1_500),
                ..Default::default()
            },
        );
        crate::utils::backend_pacer::register(&[addr], &pacer);
        // The scan already had a session taken and a fast handshake answered.
        pacer.session_taken();
        pacer.handshake_answered(addr, Duration::from_millis(20), pacer.opened());
        let probe =
            HandshakeProbe::new(Some("dual.example"), smtp, Duration::from_secs(5)).unwrap();
        let started = std::time::Instant::now();
        recheck_first_address(&fast, Duration::from_secs(5), &probe)
            .await
            .expect("the session opened again after the cooldown is served");
        assert!(
            started.elapsed() >= Duration::from_millis(1_500),
            "waited for the cooldown"
        );
        assert_eq!(pacer.service_epoch(), 0, "a fast server is not paced");
    }

    /// An SMTP server that grants STARTTLS, then reads the ClientHello and
    /// either closes (`answer`) or keeps the connection open in silence.
    fn upgrading_smtp_listener(answer: bool) -> u16 {
        use std::io::{Read, Write};
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 1024];
            stream.write_all(b"220 ready\r\n").unwrap();
            assert!(stream.read(&mut buffer).unwrap() > 0, "EHLO");
            stream
                .write_all(b"250-localhost\r\n250-STARTTLS\r\n250 OK\r\n")
                .unwrap();
            assert!(stream.read(&mut buffer).unwrap() > 0, "STARTTLS");
            stream.write_all(b"220 Ready to start TLS\r\n").unwrap();
            assert!(stream.read(&mut buffer).unwrap() > 0, "ClientHello");
            if !answer {
                // Hold the connection open past the probe's reply timeout.
                std::thread::sleep(Duration::from_secs(2));
            }
        });
        port
    }

    #[tokio::test]
    async fn starttls_upgrade_is_followed_by_the_client_hello_probe() {
        let smtp = StarttlsUpgrade {
            protocol: crate::starttls::StarttlsProtocol::SMTP,
            hostname: "dual.example".to_string(),
            server_mode: false,
        };

        // Upgraded, and the TLS side answers the ClientHello: a live service.
        let mut answering = target(upgrading_smtp_listener(true), &["127.0.0.1"]);
        assess_tcp_reachability(
            &mut answering,
            Duration::from_millis(300),
            ReachabilityGate::AnyAddress,
            Some(&probe(Some(smtp.clone()))),
        )
        .await
        .unwrap();

        // Upgraded, but nothing answers the ClientHello afterwards.
        let mut silent = target(upgrading_smtp_listener(false), &["127.0.0.1"]);
        let unreachable = assess_tcp_reachability(
            &mut silent,
            Duration::from_millis(300),
            ReachabilityGate::AnyAddress,
            Some(&probe(Some(smtp))),
        )
        .await
        .unwrap_err();
        assert_eq!(unreachable.outcomes[0].1, TcpOutcome::NoTlsReply);
    }

    #[test]
    fn probe_client_hello_avoids_the_256_to_511_byte_range() {
        let handshake_len = |probe: &HandshakeProbe| probe.client_hello.len() - 5;
        let short = HandshakeProbe::new(None, None, Duration::from_secs(1)).unwrap();
        assert!(handshake_len(&short) < 256);
        assert_eq!(short.client_hello[0], 0x16);

        for name_len in [120, 200, 340, 400] {
            let sni = format!("{}.example", "a".repeat(name_len));
            let probe = HandshakeProbe::new(Some(&sni), None, Duration::from_secs(1)).unwrap();
            assert!(
                handshake_len(&probe) >= 512,
                "{name_len}: {}",
                handshake_len(&probe)
            );
        }

        let oversized = "a".repeat(usize::from(u16::MAX));
        assert!(HandshakeProbe::new(Some(&oversized), None, Duration::from_secs(1)).is_err());
    }

    /// A one-shot proxy on 127.0.0.1 that reads the client's first bytes,
    /// answers each read with the next of `replies` and then closes.
    async fn refusing_proxy(replies: Vec<Vec<u8>>) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            for reply in replies {
                let mut request = [0u8; 512];
                assert!(client.read(&mut request).await.unwrap() > 0);
                client.write_all(&reply).await.unwrap();
            }
        });
        port
    }

    async fn gate_through(proxy: String) -> String {
        let mut target = target(443, &["192.0.2.1"]);
        crate::utils::network_runtime::scope_proxy(Some(proxy), async {
            Ok(assess_tcp_reachability(
                &mut target,
                Duration::from_secs(2),
                ReachabilityGate::AnyAddress,
                None,
            )
            .await)
        })
        .await
        .unwrap()
        .expect_err("the proxy refused the tunnel")
        .to_error()
        .to_string()
    }

    #[tokio::test]
    async fn proxy_refusal_quotes_the_proxy_answer() {
        let http = refusing_proxy(vec![
            b"HTTP/1.1 403 Forbidden\x1b[2J\r\nX-Secret: header\r\n\r\nbody".to_vec(),
        ])
        .await;
        let error = gate_through(format!("127.0.0.1:{http}")).await;
        assert!(
            error.ends_with(
                "the proxy could not connect to it (Proxy CONNECT failed: HTTP/1.1 403 Forbidden\\u{1b}[2J))"
            ),
            "{error}"
        );

        // SOCKS5: method choice, then CONNECT reply 4 (host unreachable).
        let socks = refusing_proxy(vec![vec![5, 0], vec![5, 4, 0, 1, 0, 0, 0, 0, 0, 0]]).await;
        let error = gate_through(format!("socks5://127.0.0.1:{socks}")).await;
        assert!(
            error.contains("the proxy could not connect to it (")
                && error.contains("host unreachable (reply 4))"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn socks5h_gate_probes_the_name_once() {
        // A SOCKS5 proxy that records each CONNECT request and answers
        // "host unreachable".
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = requests.clone();
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let mut greeting = [0u8; 3];
                client.read_exact(&mut greeting).await.unwrap();
                client.write_all(&[5, 0]).await.unwrap();
                let mut request = [0u8; 512];
                let length = client.read(&mut request).await.unwrap();
                seen.lock().unwrap().push(request[..length].to_vec());
                client
                    .write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
            }
        });

        let mut target = target(443, &["127.0.0.1", "127.0.0.2"]);
        target.hostname = "multi.example.test".to_string();
        let proxy = format!("socks5h://127.0.0.1:{proxy_port}");
        let error = crate::utils::network_runtime::scope_proxy_for_target(
            Some(proxy),
            "multi.example.test",
            async {
                Ok(assess_tcp_reachability(
                    &mut target,
                    Duration::from_secs(2),
                    ReachabilityGate::AnyAddress,
                    None,
                )
                .await)
            },
        )
        .await
        .unwrap()
        .expect_err("the proxy cannot reach the name")
        .to_error()
        .to_string();

        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 1, "{requests:?}");
        // ATYP 3: the hostname, not a locally resolved address.
        assert_eq!(requests[0][3], 3);
        assert!(
            error.starts_with("cannot connect to multi.example.test:443 (the proxy could not")
                && !error.contains("127.0.0."),
            "{error}"
        );
    }

    #[test]
    fn describes_other_connect_failures_by_kind() {
        assert_eq!(
            TcpOutcome::from_error_kind(ErrorKind::TimedOut),
            TcpOutcome::TimedOut
        );
        assert_eq!(
            TcpOutcome::from_error_kind(ErrorKind::NetworkUnreachable),
            TcpOutcome::Failed(ErrorKind::NetworkUnreachable)
        );
        assert_eq!(TcpOutcome::Connected.describe(), "connected");
        assert!(TcpOutcome::NoTlsReply.tcp_connected() && !TcpOutcome::TimedOut.tcp_connected());
        assert_eq!(
            TcpOutcome::Failed(ErrorKind::NetworkUnreachable).describe(),
            "connection failed: network unreachable"
        );
    }
}
