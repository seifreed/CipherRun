// Session Resumption Testing - Complete Session Resume Analysis
// Tests session IDs, session tickets (RFC 5077), and resumption behavior

mod model;
mod performance;

pub use model::{ResumptionSupport, SessionIdTest, SessionResumptionResult, SessionTicketTest};

use crate::Result;
use crate::error::TlsError;
use crate::utils::network::Target;
use foreign_types_shared::ForeignTypeRef;
use openssl::ssl::{
    SslConnector, SslMethod, SslOptions, SslSession, SslSessionCacheMode, SslSessionRef, SslStream,
    SslVerifyMode, SslVersion,
};
use std::ffi::{c_int, c_void};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Session resumption tester
#[derive(Clone)]
pub struct SessionResumptionTester {
    target: Target,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_server_mode: bool,
    starttls_hostname: Option<String>,
    sni_hostname: Option<String>,
    connect_timeout: Duration,
    retry_config: Option<crate::utils::retry::RetryConfig>,
    /// Protocol version every probe handshake is pinned to (`quick_probe`).
    pinned_version: Option<SslVersion>,
}

impl SessionResumptionTester {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            starttls: None,
            starttls_server_mode: false,
            starttls_hostname: None,
            sni_hostname: None,
            connect_timeout: Duration::from_secs(10),
            retry_config: None,
            pinned_version: None,
        }
    }

    pub fn with_starttls(
        mut self,
        protocol: Option<crate::starttls::StarttlsProtocol>,
        hostname: Option<String>,
    ) -> Self {
        self.starttls = protocol;
        self.starttls_hostname = hostname;
        self
    }

    pub fn with_starttls_server_mode(mut self, server_mode: bool) -> Self {
        self.starttls_server_mode = server_mode;
        self
    }

    pub fn with_sni(mut self, hostname: Option<String>) -> Self {
        self.sni_hostname = hostname;
        self
    }

    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    pub fn with_retry_config(mut self, config: Option<crate::utils::retry::RetryConfig>) -> Self {
        self.retry_config = config;
        self
    }

    /// Check if an SSL session is still valid (not expired)
    ///
    /// Sessions have a timeout (typically 24 hours for TLS 1.2, longer for TLS 1.3).
    /// Using an expired session can cause:
    /// - Silent handshake failures
    /// - False negatives in resumption tests
    fn is_session_valid(session: &SslSession) -> bool {
        let current_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self::session_times_valid(session.time(), session.timeout(), current_time)
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    fn session_times_valid<T, U>(session_time: T, timeout: U, current_time: u64) -> bool
    where
        T: TryInto<i64>,
        U: TryInto<i64>,
    {
        let Ok(session_time) = session_time.try_into() else {
            return false;
        };
        let Ok(timeout) = timeout.try_into() else {
            return false;
        };
        let Ok(session_time) = u64::try_from(session_time) else {
            return false;
        };
        let Ok(timeout) = u64::try_from(timeout) else {
            return false;
        };

        // Session is valid if current time is less than session time + timeout
        // Also check that session_time is not in the future (clock skew protection)
        if timeout == 0 {
            return current_time >= session_time;
        }
        // Both inputs are bounded by i64::MAX above, so their sum fits in u64.
        let expires_at = session_time + timeout;
        current_time >= session_time && current_time < expires_at
    }

    /// Run complete session resumption tests
    pub async fn test(&self) -> Result<SessionResumptionResult> {
        let session_id = self.test_session_id_reuse().await?;
        let session_ticket = self.test_session_ticket().await?;

        let inconclusive = (session_id.inconclusive || session_ticket.inconclusive)
            && !session_id.reuse_successful
            && !session_ticket.reuse_successful;
        let resumption_support = classify_resumption_support(
            session_id.reuse_successful,
            session_ticket.reuse_successful,
            inconclusive,
        );

        let performance_resumed = session_id.reuse_successful || session_ticket.reuse_successful;
        let (performance_gain, performance_note) = performance_measurement_if_resumed(
            performance_resumed,
            self.measure_performance_gain(),
        )
        .await;

        let details = format!(
            "Session resumption: {}. Session ID reuse: {}/{}. Ticket reuse: {}{}",
            resumption_support.as_str(),
            session_id.reuse_count,
            session_id.connections_tested,
            session_ticket.reuse_successful,
            performance_note
        );

        Ok(SessionResumptionResult {
            session_id_reuse: session_id,
            session_ticket,
            resumption_support,
            inconclusive,
            performance_gain,
            details,
        })
    }

    /// Lightweight resumption probe for one row of the protocol phase.
    ///
    /// Reports `(session-id caching, session tickets)` for `protocol` from
    /// one probe per mechanism, every handshake pinned to that protocol so a
    /// row reflects its own evidence (a server can issue TLS 1.3 tickets but
    /// no TLS 1.2 ones, e.g. `openssl s_server -no_ticket`). Session-ID
    /// caching is tested with tickets disabled, so only a server-side cache
    /// can resume; TLS 1.3 has no session-ID resumption, so its caching is
    /// `None`. Tickets count only when the server issued a ticket (RFC 5077,
    /// or a TLS 1.3 NewSessionTicket) that it then accepted. Each dimension
    /// is `None` when its probe could not reach a verdict (connection or
    /// handshake failure, or a protocol the local OpenSSL cannot speak), so
    /// the caller surfaces an honest "unknown" rather than a false negative.
    pub async fn quick_probe(
        &self,
        protocol: crate::protocols::Protocol,
    ) -> (Option<bool>, Option<bool>) {
        let Some(version) = resumption_probe_version(protocol) else {
            return (None, None);
        };
        let mut pinned = self.clone();
        pinned.pinned_version = Some(version);
        let caching = if version == SslVersion::TLS1_3 {
            None
        } else {
            pinned
                .probe_resumption_mechanism(ResumptionMechanism::SessionId)
                .await
        };
        let tickets = pinned
            .probe_resumption_mechanism(ResumptionMechanism::Ticket)
            .await;
        (caching, tickets)
    }

    async fn probe_resumption_mechanism(&self, mechanism: ResumptionMechanism) -> Option<bool> {
        let session =
            match initial_mechanism_session(mechanism, self.establish_session(mechanism).await) {
                Ok(session) => session,
                Err(verdict) => return verdict,
            };
        match self.try_resume_with_session(mechanism, session).await {
            Ok(resumed) => Some(resumed),
            Err(error) => mechanism_probe_unknown(mechanism, &error),
        }
    }

    async fn prepare_stream(&self) -> Result<std::net::TcpStream> {
        let addr = self
            .target
            .socket_addrs()
            .first()
            .copied()
            .ok_or(crate::TlsError::NoSocketAddresses)?;

        let mut stream = crate::utils::network::connect_with_timeout(
            addr,
            self.connect_timeout,
            self.retry_config.as_ref(),
        )
        .await?;

        if let Some(starttls_proto) = self.starttls {
            let hostname = self
                .starttls_hostname
                .clone()
                .unwrap_or_else(|| self.target.hostname.clone());
            let negotiator = crate::starttls::protocols::get_negotiator(
                starttls_proto,
                hostname,
                self.starttls_server_mode,
            );
            crate::starttls::protocols::negotiate_starttls_paced(
                addr,
                negotiator.as_ref(),
                &mut stream,
                self.connect_timeout,
            )
            .await
            .map_err(|error| TlsError::StarttlsError {
                protocol: starttls_proto.to_string(),
                details: format!(
                    "STARTTLS negotiation failed before session resumption test: {error}"
                ),
            })?;
        }

        crate::utils::network::into_blocking_std_stream(stream, self.connect_timeout)
    }

    fn build_connector(&self, mechanism: ResumptionMechanism) -> Result<SslConnector> {
        let mut builder = SslConnector::builder(SslMethod::tls())?;
        // Certificate validity is irrelevant to whether a server offers session
        // resumption; a verifying connector would fail the handshake on bad-cert
        // hosts and report resumption as unsupported/inconclusive.
        builder.set_verify(SslVerifyMode::NONE);
        // Resumption is a server property: offer every suite and version the
        // local OpenSSL has (anonymous, NULL, IDEA, SEED, DSS; TLS 1.0/1.1 at
        // security level 0), or a server offering only such suites never completes the
        // first handshake and its resumption reads as unknown.
        crate::utils::legacy_openssl::accept_legacy_servers(&mut builder)?;
        builder.set_session_cache_mode(SslSessionCacheMode::CLIENT);
        if mechanism == ResumptionMechanism::SessionId {
            // Session-ID caching only exists up to TLS 1.2, and without the
            // ticket extension a resumption can only come from the server cache.
            builder.set_max_proto_version(Some(SslVersion::TLS1_2))?;
            builder.set_options(SslOptions::NO_TICKET);
        }
        if let Some(version) = self.pinned_version {
            builder.set_min_proto_version(Some(version))?;
            builder.set_max_proto_version(Some(version))?;
        }
        Ok(builder.build())
    }

    fn establish_session_sync(
        &self,
        stream: std::net::TcpStream,
        mechanism: ResumptionMechanism,
    ) -> Result<Option<SslSession>> {
        let connector = self.build_connector(mechanism)?;
        let (hostname, use_sni) = crate::utils::network::openssl_hostname_and_sni(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );
        let mut ssl_stream = connector
            .configure()?
            .use_server_name_indication(use_sni)
            .connect(&hostname, stream)
            .map_err(handshake_error)?;
        if ssl_stream.ssl().version2() == Some(SslVersion::TLS1_3) {
            let trigger = self.ticket_trigger_request(&hostname);
            read_post_handshake_tickets(&mut ssl_stream, self.connect_timeout, trigger.as_deref())?;
        }
        // OpenSSL marks a session unresumable when its connection is freed
        // without a close_notify or ends in a fatal alert (e.g. an unexpected
        // EOF), and that flag is not serialized: resuming from an encoded copy
        // keeps a probe from defeating its own resumption attempt.
        let session = reencoded_session(ssl_stream.ssl().session())?;
        close_probe_connection(&mut ssl_stream);
        Ok(session)
    }

    /// A request that makes a direct-TLS (HTTPS) server write, so servers that
    /// defer TLS 1.3 tickets until their next write send them. STARTTLS
    /// services get nothing: a stray request would be a protocol error there.
    fn ticket_trigger_request(&self, hostname: &str) -> Option<Vec<u8>> {
        if self.starttls.is_some() {
            return None;
        }
        Some(
            format!("HEAD / HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n")
                .into_bytes(),
        )
    }

    fn resume_with_session_sync(
        &self,
        stream: std::net::TcpStream,
        mechanism: ResumptionMechanism,
        session: &SslSession,
    ) -> Result<bool> {
        // Validate session hasn't expired before attempting resumption
        // This prevents false negatives from using stale sessions
        ensure_session_is_valid(Self::is_session_valid(session))?;

        let connector = self.build_connector(mechanism)?;
        let (hostname, use_sni) = crate::utils::network::openssl_hostname_and_sni(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );
        let mut ssl = connector
            .configure()?
            .use_server_name_indication(use_sni)
            .into_ssl(&hostname)?;
        // SAFETY: Setting a session is safe as long as the session is valid.
        // We've validated the session hasn't expired above. The session must not
        // be used concurrently (which we ensure by not sharing it across threads).
        unsafe {
            ssl.set_session(session)?;
        }
        let mut ssl_stream = SslStream::new(ssl, stream)?;
        ssl_stream.connect().map_err(map_resume_handshake_error)?;
        let reused = ssl_stream.ssl().session_reused();
        close_probe_connection(&mut ssl_stream);
        Ok(reused)
    }

    /// A session from a first handshake; one the server (or a connection
    /// limiter) reset is set up again while the backend throttles this
    /// client (see `crate::utils::backend_pacer`).
    async fn establish_session(
        &self,
        mechanism: ResumptionMechanism,
    ) -> Result<Option<SslSession>> {
        let addr = self
            .target
            .socket_addrs()
            .first()
            .copied()
            .ok_or(crate::TlsError::NoSocketAddresses)?;
        crate::utils::backend_pacer::retry_resets(
            addr,
            crate::utils::backend_pacer::error_run,
            || self.establish_session_once(mechanism),
        )
        .await
    }

    async fn establish_session_once(
        &self,
        mechanism: ResumptionMechanism,
    ) -> Result<Option<SslSession>> {
        let std_stream = self.prepare_stream().await?;
        let tester = self.clone();
        let result = crate::utils::task::spawn_blocking_with_current_span(move || {
            tester.establish_session_sync(std_stream, mechanism)
        })
        .await;
        map_session_task_result(result, "Session establish")
    }

    async fn try_resume_with_session(
        &self,
        mechanism: ResumptionMechanism,
        session: SslSession,
    ) -> Result<bool> {
        let std_stream = self.prepare_stream().await?;
        let tester = self.clone();
        let result = crate::utils::task::spawn_blocking_with_current_span(move || {
            tester.resume_with_session_sync(std_stream, mechanism, &session)
        })
        .await;
        map_session_task_result(result, "Session resume")
    }

    /// Test session ID reuse
    async fn test_session_id_reuse(&self) -> Result<SessionIdTest> {
        let session = match session_id_initial_outcome(
            self.establish_session(ResumptionMechanism::SessionId).await,
        ) {
            Ok(session) => session,
            Err(outcome) => return Ok(outcome),
        };

        let session_id_length = session.id().len();

        if session_id_length == 0 {
            return Ok(SessionIdTest {
                supported: false,
                session_id_length: Some(0),
                reuse_successful: false,
                connections_tested: 1,
                reuse_count: 0,
                inconclusive: false,
            });
        }

        let mut reuse_count = 0;
        let mut resume_errors = 0;
        let connections_tested = 5;

        for _ in 0..connections_tested {
            record_session_id_resume(
                self.try_resume_with_session(ResumptionMechanism::SessionId, session.clone())
                    .await,
                &mut reuse_count,
                &mut resume_errors,
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let reuse_successful = reuse_count > 0;
        let inconclusive = !reuse_successful && resume_errors == connections_tested;

        Ok(SessionIdTest {
            supported: reuse_successful,
            session_id_length: Some(session_id_length),
            reuse_successful,
            connections_tested,
            reuse_count,
            inconclusive,
        })
    }

    /// Test session ticket (RFC 5077, or a TLS 1.3 NewSessionTicket).
    ///
    /// Ticket support needs the server to issue a ticket and then accept it;
    /// a session without a ticket can only resume from the server cache.
    async fn test_session_ticket(&self) -> Result<SessionTicketTest> {
        let session = match session_ticket_initial_outcome(
            self.establish_session(ResumptionMechanism::Ticket).await,
        ) {
            Ok(session) => session,
            Err(outcome) => return Ok(outcome),
        };

        if !ResumptionMechanism::Ticket.session_can_resume(&session) {
            return Ok(unavailable_session_ticket(false));
        }

        let (reuse_successful, inconclusive) = session_ticket_resume_outcome(
            self.try_resume_with_session(ResumptionMechanism::Ticket, session)
                .await,
        );

        Ok(SessionTicketTest {
            supported: reuse_successful,
            ticket_lifetime: None,
            ticket_size: None,
            reuse_successful,
            new_ticket_on_resume: reuse_successful,
            inconclusive,
        })
    }
}

fn classify_resumption_support(
    session_id_reuse: bool,
    session_ticket_reuse: bool,
    inconclusive: bool,
) -> ResumptionSupport {
    if session_id_reuse && session_ticket_reuse {
        ResumptionSupport::Full
    } else if session_id_reuse {
        ResumptionSupport::SessionIdOnly
    } else if session_ticket_reuse {
        ResumptionSupport::TicketOnly
    } else if inconclusive {
        ResumptionSupport::Unknown
    } else {
        ResumptionSupport::None
    }
}

fn performance_measurement_result(result: Result<f64>) -> (Option<f64>, String) {
    match result {
        Ok(gain) => (Some(gain), String::new()),
        Err(error) => (None, format!(". Performance measurement failed: {error}")),
    }
}

async fn performance_measurement_if_resumed<Fut>(
    resumed: bool,
    measure: Fut,
) -> (Option<f64>, String)
where
    Fut: std::future::Future<Output = Result<f64>>,
{
    if resumed {
        performance_measurement_result(measure.await)
    } else {
        (None, String::new())
    }
}

fn ensure_session_is_valid(is_valid: bool) -> Result<()> {
    if is_valid {
        Ok(())
    } else {
        Err(TlsError::InvalidHandshake {
            details: "Session has expired and cannot be used for resumption".to_string(),
        })
    }
}

fn map_resume_handshake_error(error: impl std::fmt::Display) -> TlsError {
    TlsError::InvalidHandshake {
        details: format!("TLS resume handshake failed: {error}"),
    }
}

fn map_session_task_result<T>(
    result: std::result::Result<Result<T>, tokio::task::JoinError>,
    operation: &str,
) -> Result<T> {
    result.map_err(|error| map_session_task_join_error(operation, error))?
}

fn session_id_initial_outcome(
    result: Result<Option<SslSession>>,
) -> std::result::Result<SslSession, SessionIdTest> {
    match result {
        Ok(Some(session)) => Ok(session),
        Ok(None) => Err(unavailable_session_id(false)),
        Err(_) => Err(unavailable_session_id(true)),
    }
}

fn unavailable_session_id(inconclusive: bool) -> SessionIdTest {
    SessionIdTest {
        supported: false,
        session_id_length: None,
        reuse_successful: false,
        connections_tested: 1,
        reuse_count: 0,
        inconclusive,
    }
}

fn session_ticket_initial_outcome(
    result: Result<Option<SslSession>>,
) -> std::result::Result<SslSession, SessionTicketTest> {
    match result {
        Ok(Some(session)) => Ok(session),
        Ok(None) => Err(unavailable_session_ticket(false)),
        Err(_) => Err(unavailable_session_ticket(true)),
    }
}

fn unavailable_session_ticket(inconclusive: bool) -> SessionTicketTest {
    SessionTicketTest {
        supported: false,
        ticket_lifetime: None,
        ticket_size: None,
        reuse_successful: false,
        new_ticket_on_resume: false,
        inconclusive,
    }
}

fn record_session_id_resume(
    result: Result<bool>,
    reuse_count: &mut usize,
    resume_errors: &mut usize,
) {
    match result {
        Ok(true) => *reuse_count += 1,
        Ok(false) => {}
        Err(_) => *resume_errors += 1,
    }
}

fn session_ticket_resume_outcome(result: Result<bool>) -> (bool, bool) {
    match result {
        Ok(resumed) => (resumed, false),
        Err(_) => (false, true),
    }
}

fn map_session_task_join_error(operation: &str, error: tokio::task::JoinError) -> TlsError {
    TlsError::Other(format!("{operation} join error: {error}"))
}

/// Which resumption mechanism a probe exercises.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResumptionMechanism {
    /// Server-side session-ID cache (TLS 1.2, no ticket extension).
    SessionId,
    /// Session tickets: RFC 5077 in TLS 1.2, NewSessionTicket in TLS 1.3.
    Ticket,
}

impl ResumptionMechanism {
    fn name(self) -> &'static str {
        match self {
            Self::SessionId => "session_id",
            Self::Ticket => "ticket",
        }
    }

    /// Whether the server handed out what this mechanism resumes from: a
    /// session ID for the cache, a ticket for ticket resumption.
    fn session_can_resume(self, session: &SslSessionRef) -> bool {
        match self {
            Self::SessionId => !session.id().is_empty(),
            Self::Ticket => session_has_ticket(session),
        }
    }
}

unsafe extern "C" {
    fn SSL_SESSION_has_ticket(session: *const c_void) -> c_int;
}

fn session_has_ticket(session: &SslSessionRef) -> bool {
    // SAFETY: the pointer comes from a live session reference and the call
    // only reads whether the session holds a ticket.
    unsafe { SSL_SESSION_has_ticket(session.as_ptr().cast::<c_void>()) == 1 }
}

/// Longest wait for TLS 1.3 tickets, which arrive after the handshake.
const POST_HANDSHAKE_TICKET_WAIT: Duration = Duration::from_secs(1);

/// Process the NewSessionTicket messages a TLS 1.3 server sends after the
/// handshake; until then the client session has no ticket to resume from.
///
/// BoringSSL-based servers (Google, Cloudflare) hold their tickets back until
/// they next write, so `trigger` (an HTTP request on direct TLS targets)
/// makes them answer; the tickets precede the response data.
///
/// A fatal alert in place of the tickets is an error: the server rejected
/// the connection after the client's Finished (a TLS 1.3 server requiring a
/// client certificate sends `certificate_required`), so it never got as far
/// as issuing tickets and their absence says nothing about ticket support.
fn read_post_handshake_tickets(
    stream: &mut SslStream<std::net::TcpStream>,
    limit: Duration,
    trigger: Option<&[u8]>,
) -> Result<()> {
    let wait = POST_HANDSHAKE_TICKET_WAIT.min(limit);
    if let Err(error) = crate::utils::socket_options::set_read_timeout(stream.get_ref(), Some(wait))
    {
        log_ticket_wait_end("set_read_timeout", &error);
        return Ok(());
    }
    if let Some(request) = trigger
        && let Err(error) = stream.ssl_write(request)
    {
        log_ticket_wait_end("write_trigger", &error);
        rejected_by_alert(&error)?;
        // A server that refused the client and then reset the connection
        // (it closed with the client's Finished unread) makes the write
        // fail, but its alert is still waiting to be read.
    }
    // Servers that send nothing until the client speaks end the read with a
    // timeout once their tickets have been processed.
    let mut buffer = [0u8; 512];
    if let Err(error) = stream.ssl_read(&mut buffer) {
        log_ticket_wait_end("read", &error);
        rejected_by_alert(&error)?;
        return reset_before_tickets(stream, &error);
    }
    Ok(())
}

/// A reset before any ticket arrived (a connection limiter's, or a failing
/// server's) says nothing about ticket support, so it is an error that the
/// pacer may retry; after a ticket it is the end of the wait.
fn reset_before_tickets(
    stream: &SslStream<std::net::TcpStream>,
    error: &openssl::ssl::Error,
) -> Result<()> {
    match crate::utils::backend_pacer::openssl_reset(error) {
        Some(reset) if !stream.ssl().session().is_some_and(session_has_ticket) => Err(reset),
        _ => Ok(()),
    }
}

/// A first handshake's failure; a reset stays a reset for the pacer.
fn handshake_error(error: openssl::ssl::HandshakeError<std::net::TcpStream>) -> TlsError {
    crate::utils::backend_pacer::handshake_reset(&error).unwrap_or_else(|| error.into())
}

/// OpenSSL reports a received alert as reason `SSL_AD_REASON_OFFSET` (1000)
/// plus the alert description (RFC 8446 §6).
const SSL_AD_REASON_OFFSET: i32 = 1000;

/// `Err` when `error` is an alert the server sent; timeouts and closes are
/// the normal end of the ticket wait.
fn rejected_by_alert(error: &openssl::ssl::Error) -> Result<()> {
    let alert = error.ssl_error().and_then(|stack| {
        stack
            .errors()
            .iter()
            .map(|entry| entry.reason_code() - SSL_AD_REASON_OFFSET)
            .find(|description| (0..=255).contains(description))
    });
    match alert {
        Some(description) => Err(TlsError::Other(format!(
            "server ended the connection with alert {description} before issuing session tickets"
        ))),
        None => Ok(()),
    }
}

fn log_ticket_wait_end(stage: &str, error: &dyn std::fmt::Display) {
    tracing::debug!(event_name = "session_resumption.ticket_wait.ended", stage, error = %error, "Stopped waiting for TLS 1.3 session tickets");
}

/// A DER round-trip of `session`, which drops OpenSSL's unserialized
/// not-resumable flag (see `establish_session_sync`).
fn reencoded_session(
    session: Option<&SslSessionRef>,
) -> std::result::Result<Option<SslSession>, openssl::error::ErrorStack> {
    session
        .map(|session| session.to_der().and_then(|der| SslSession::from_der(&der)))
        .transpose()
}

/// Send close_notify so neither side discards the session as unclean.
fn close_probe_connection(stream: &mut SslStream<std::net::TcpStream>) {
    if let Err(error) = stream.shutdown() {
        tracing::debug!(event_name = "session_resumption.close_notify.failed", error = %error, "Could not send close_notify after a resumption probe");
    }
}

/// The session a mechanism probe can resume, or its verdict when there is
/// none: no session ID or no ticket means "not supported", a failed
/// handshake means "unknown".
/// The OpenSSL version a protocol row's resumption probe is pinned to;
/// `None` for protocols without TLS session resumption (SSLv2, QUIC).
fn resumption_probe_version(protocol: crate::protocols::Protocol) -> Option<SslVersion> {
    use crate::protocols::Protocol;
    match protocol {
        Protocol::SSLv3 => Some(SslVersion::SSL3),
        Protocol::TLS10 => Some(SslVersion::TLS1),
        Protocol::TLS11 => Some(SslVersion::TLS1_1),
        Protocol::TLS12 => Some(SslVersion::TLS1_2),
        Protocol::TLS13 => Some(SslVersion::TLS1_3),
        Protocol::SSLv2 | Protocol::QUIC => None,
    }
}

fn initial_mechanism_session(
    mechanism: ResumptionMechanism,
    result: Result<Option<SslSession>>,
) -> std::result::Result<SslSession, Option<bool>> {
    match result {
        Ok(Some(session)) if mechanism.session_can_resume(&session) => Ok(session),
        Ok(_) => Err(Some(false)),
        Err(error) => Err(mechanism_probe_unknown(mechanism, &error)),
    }
}

fn mechanism_probe_unknown(mechanism: ResumptionMechanism, error: &TlsError) -> Option<bool> {
    tracing::debug!(event_name = "session_resumption.probe.inconclusive", mechanism = mechanism.name(), error = %error, "Session resumption probe could not reach a verdict");
    None
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, SocketAddr};
    use std::sync::Arc;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn test_resumption_support_display() {
        assert_eq!(
            ResumptionSupport::Full.as_str(),
            "Full (Session ID + Tickets)"
        );
        assert_eq!(ResumptionSupport::SessionIdOnly.as_str(), "Session ID Only");
        assert_eq!(
            ResumptionSupport::TicketOnly.as_str(),
            "Session Tickets Only"
        );
        assert_eq!(ResumptionSupport::None.as_str(), "None");
        assert_eq!(
            ResumptionSupport::Unknown.as_str(),
            "Unknown (test inconclusive)"
        );
    }

    #[test]
    fn test_resumption_support_classifies_all_probe_outcomes() {
        let cases = [
            (true, true, false, ResumptionSupport::Full),
            (true, false, false, ResumptionSupport::SessionIdOnly),
            (false, true, false, ResumptionSupport::TicketOnly),
            (false, false, true, ResumptionSupport::Unknown),
            (false, false, false, ResumptionSupport::None),
            (true, false, true, ResumptionSupport::SessionIdOnly),
        ];

        for (session_id, ticket, inconclusive, expected) in cases {
            assert_eq!(
                classify_resumption_support(session_id, ticket, inconclusive),
                expected
            );
        }
    }

    #[test]
    fn test_performance_measurement_result_preserves_success_and_failure_context() {
        assert_eq!(
            performance_measurement_result(Ok(1.5)),
            (Some(1.5), String::new())
        );

        let (gain, note) = performance_measurement_result(Err(TlsError::Other("fixture".into())));
        assert_eq!(gain, None);
        assert!(note.contains("Performance measurement failed: fixture"));
    }

    #[tokio::test]
    async fn test_performance_measurement_runs_only_after_successful_resumption() {
        // One shared future type keeps every call on the same instantiation.
        async fn measurement(called: &std::cell::Cell<bool>, outcome: Result<f64>) -> Result<f64> {
            called.set(true);
            outcome
        }

        let called = std::cell::Cell::new(false);
        let skipped =
            performance_measurement_if_resumed(false, measurement(&called, Ok(1.0))).await;
        assert_eq!(skipped, (None, String::new()));
        assert!(!called.get());

        let measured =
            performance_measurement_if_resumed(true, measurement(&called, Ok(1.5))).await;
        assert_eq!(measured, (Some(1.5), String::new()));
        assert!(called.get());

        let failed = performance_measurement_if_resumed(
            true,
            measurement(&called, Err(TlsError::Other("fixture".into()))),
        )
        .await;
        assert_eq!(failed.0, None);
        assert!(failed.1.contains("Performance measurement failed: fixture"));
    }

    #[test]
    fn test_expired_session_is_rejected_before_a_resume_attempt() {
        assert!(ensure_session_is_valid(true).is_ok());
        assert!(matches!(
            ensure_session_is_valid(false),
            Err(TlsError::InvalidHandshake { details })
                if details == "Session has expired and cannot be used for resumption"
        ));
    }

    #[test]
    fn test_resume_handshake_error_keeps_diagnostic_context() {
        let error = map_resume_handshake_error("peer rejected the handshake");
        assert!(matches!(
            error,
            TlsError::InvalidHandshake { details }
                if details == "TLS resume handshake failed: peer rejected the handshake"
        ));
    }

    #[test]
    fn test_initial_session_outcomes_distinguish_absence_and_failure() {
        assert!(matches!(
            session_id_initial_outcome(Ok(None)),
            Err(SessionIdTest {
                inconclusive: false,
                connections_tested: 1,
                ..
            })
        ));
        assert!(matches!(
            session_id_initial_outcome(Err(TlsError::Other("fixture".into()))),
            Err(SessionIdTest {
                inconclusive: true,
                connections_tested: 1,
                ..
            })
        ));
        assert!(matches!(
            session_ticket_initial_outcome(Ok(None)),
            Err(SessionTicketTest {
                inconclusive: false,
                ..
            })
        ));
        assert!(matches!(
            session_ticket_initial_outcome(Err(TlsError::Other("fixture".into()))),
            Err(SessionTicketTest {
                inconclusive: true,
                ..
            })
        ));
    }

    #[test]
    fn test_session_resume_outcomes_update_attempt_counters_and_ticket_status() {
        let (mut reused, mut errors) = (0, 0);
        record_session_id_resume(Ok(true), &mut reused, &mut errors);
        record_session_id_resume(Ok(false), &mut reused, &mut errors);
        record_session_id_resume(
            Err(TlsError::Other("fixture".into())),
            &mut reused,
            &mut errors,
        );
        assert_eq!((reused, errors), (1, 1));

        assert_eq!(session_ticket_resume_outcome(Ok(true)), (true, false));
        assert_eq!(session_ticket_resume_outcome(Ok(false)), (false, false));
        assert_eq!(
            session_ticket_resume_outcome(Err(TlsError::Other("fixture".into()))),
            (false, true)
        );
    }

    #[test]
    fn test_session_resumption_result_details_contains_counts() {
        let result = SessionResumptionResult {
            session_id_reuse: SessionIdTest {
                supported: true,
                session_id_length: Some(32),
                reuse_successful: true,
                connections_tested: 3,
                reuse_count: 2,
                inconclusive: false,
            },
            session_ticket: SessionTicketTest {
                supported: false,
                ticket_lifetime: None,
                ticket_size: None,
                reuse_successful: false,
                new_ticket_on_resume: false,
                inconclusive: false,
            },
            resumption_support: ResumptionSupport::SessionIdOnly,
            inconclusive: false,
            performance_gain: None,
            details:
                "Session resumption: Session ID Only. Session ID reuse: 2/3. Ticket reuse: false"
                    .to_string(),
        };
        assert!(result.details.contains("2/3"));
        assert!(matches!(
            result.resumption_support,
            ResumptionSupport::SessionIdOnly
        ));
    }

    #[test]
    fn test_negative_session_times_are_invalid() {
        assert!(!SessionResumptionTester::session_times_valid(
            -1_i128, 60_i128, 10
        ));
        assert!(!SessionResumptionTester::session_times_valid(
            1_i128, -60_i128, 10
        ));
    }

    #[test]
    fn test_session_time_conversion_failures_and_zero_timeout() {
        // i128 inputs can both fail and succeed the i64 conversion, so the
        // checks below exercise every branch through one instantiation.
        let too_large = i128::from(i64::MAX) + 1;
        assert!(!SessionResumptionTester::session_times_valid(
            too_large, 60_i128, 10
        ));
        assert!(!SessionResumptionTester::session_times_valid(
            1_i128, too_large, 10
        ));
        assert!(!SessionResumptionTester::session_times_valid(
            10_i128, 0_i128, 9
        ));
        assert!(SessionResumptionTester::session_times_valid(
            10_i128, 0_i128, 10
        ));
        assert!(SessionResumptionTester::session_times_valid(
            10_i128, 0_i128, 11
        ));
        assert!(SessionResumptionTester::session_times_valid(
            10_i128, 5_i128, 12
        ));
        assert!(!SessionResumptionTester::session_times_valid(
            10_i128, 5_i128, 15
        ));
    }

    #[tokio::test]
    async fn test_session_task_join_error_preserves_operation_context() {
        for operation in ["Session establish", "Session resume"] {
            let task = tokio::spawn(async {});
            task.abort();
            let join_error = task.await.expect_err("aborted task should fail to join");

            let error = map_session_task_result::<()>(Err(join_error), operation)
                .expect_err("aborted blocking task should map to an error");

            assert!(error.to_string().contains(operation));
            assert!(error.to_string().contains("join error"));
        }
    }

    #[test]
    fn test_session_expiry_boundary_is_invalid() {
        assert!(!SessionResumptionTester::session_times_valid(
            i128::from(i64::MAX),
            i128::from(i64::MAX),
            u64::MAX - 1
        ));
    }

    #[test]
    fn test_starttls_configuration_is_stored() {
        let target = Target::with_ips(
            "example.com".to_string(),
            443,
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap();

        let tester = SessionResumptionTester::new(target)
            .with_starttls(
                Some(crate::starttls::StarttlsProtocol::XMPP),
                Some("xmpp.example.com".to_string()),
            )
            .with_starttls_server_mode(true)
            .with_sni(Some("tls.example.com".to_string()))
            .with_connect_timeout(Duration::from_secs(7));

        assert_eq!(
            tester.starttls,
            Some(crate::starttls::StarttlsProtocol::XMPP)
        );
        assert_eq!(
            tester.starttls_hostname.as_deref(),
            Some("xmpp.example.com")
        );
        assert!(tester.starttls_server_mode);
        assert_eq!(tester.sni_hostname.as_deref(), Some("tls.example.com"));
        assert_eq!(tester.connect_timeout, Duration::from_secs(7));
    }

    #[test]
    fn test_retry_configuration_is_stored() {
        let target = Target::with_ips(
            "example.com".to_string(),
            443,
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap();
        let retry = crate::utils::retry::RetryConfig::no_retry();

        let tester = SessionResumptionTester::new(target).with_retry_config(Some(retry));

        assert_eq!(tester.retry_config.unwrap().max_retries, 0);
    }

    async fn spawn_tls_server(
        max_accepts: usize,
        tls12_only: bool,
    ) -> (SocketAddr, std::path::PathBuf) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );

        let builder = if tls12_only {
            crate::utils::rustls_provider::test_config::server_builder_with_versions(&[
                &rustls::version::TLS12,
            ])
        } else {
            crate::utils::rustls_provider::test_config::server_builder()
        };
        let config = builder
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();

        let acceptor = TlsAcceptor::from(Arc::new(config));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let tmp = std::env::temp_dir();
        let cert_path = tmp.join(format!(
            "cipherrun_test_cert_{}_{}.pem",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();

        // SAFETY: This test runs in isolation and cleans up after itself.
        // The SSL_CERT_FILE env var is only set for the duration of this test.
        // Using unsafe because set_var requires unsafe in newer Rust versions.
        // This could cause issues if tests run in parallel, so test isolation is assumed.
        unsafe {
            std::env::set_var("SSL_CERT_FILE", &cert_path);
        }

        tokio::spawn(async move {
            let mut remaining = max_accepts;
            while remaining > 0 {
                if let Ok((stream, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    let _ = acceptor.accept(stream).await;
                }
                remaining -= 1;
            }
        });

        (addr, cert_path)
    }

    /// Serve `accepts` TLS handshakes from a rustls server limited to
    /// `versions`, optionally issuing TLS 1.2 tickets (RFC 5077).
    async fn spawn_resumption_server(
        accepts: usize,
        versions: &[&'static rustls::SupportedProtocolVersion],
        tls12_tickets: bool,
    ) -> SocketAddr {
        let mut config = resumption_server_config(versions);
        if tls12_tickets {
            config.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new().unwrap();
        }
        serve_tls(config, accepts, b"").await
    }

    fn resumption_server_config(
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> rustls::ServerConfig {
        crate::utils::insecure_tls::ensure_ring_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );
        crate::utils::rustls_provider::test_config::server_builder_with_versions(versions)
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key_der)
            .unwrap()
    }

    /// Accept `accepts` connections; each writes `reply` (when not empty),
    /// waits for the client to close, then closes cleanly.
    async fn serve_tls(
        config: rustls::ServerConfig,
        accepts: usize,
        reply: &'static [u8],
    ) -> SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..accepts {
                let (stream, _) = listener.accept().await.unwrap();
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    if !reply.is_empty() {
                        tls.write_all(reply).await.unwrap();
                        let mut drained = Vec::new();
                        // The client's close_notify (or its reset) ends the read.
                        let ended = tls.read_to_end(&mut drained).await;
                        tracing::debug!(ended = ?ended.map(drop), "test TLS server read ended");
                    }
                    tls.shutdown().await.ok();
                }
            }
        });
        addr
    }

    async fn quick_probe_local(
        addr: SocketAddr,
        protocol: crate::protocols::Protocol,
    ) -> (Option<bool>, Option<bool>) {
        let target = Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap();
        SessionResumptionTester::new(target)
            .quick_probe(protocol)
            .await
    }

    #[test]
    fn ticket_trigger_is_an_http_request_only_for_direct_tls() {
        let target = Target::with_ips(
            "example.com".to_string(),
            443,
            vec![IpAddr::from([192, 0, 2, 1])],
        )
        .unwrap();
        let direct = SessionResumptionTester::new(target.clone());
        assert_eq!(
            direct.ticket_trigger_request("example.com").as_deref(),
            Some(&b"HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"[..])
        );
        let starttls = SessionResumptionTester::new(target)
            .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP), None);
        assert_eq!(starttls.ticket_trigger_request("example.com"), None);
    }

    #[test]
    fn initial_mechanism_session_separates_missing_sessions_from_failures() {
        for mechanism in [ResumptionMechanism::SessionId, ResumptionMechanism::Ticket] {
            assert!(matches!(
                initial_mechanism_session(mechanism, Ok(None)),
                Err(Some(false))
            ));
            assert!(matches!(
                initial_mechanism_session(mechanism, Err(TlsError::Other("fixture".into()))),
                Err(None)
            ));
        }
    }

    #[tokio::test]
    async fn ticket_test_reports_no_support_when_the_server_issues_no_ticket() {
        let addr = spawn_resumption_server(1, &[&rustls::version::TLS12], false).await;
        let target = Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap();
        let result = SessionResumptionTester::new(target)
            .test_session_ticket()
            .await
            .unwrap();
        assert!(!result.supported);
        assert!(!result.inconclusive);
    }

    #[tokio::test]
    async fn quick_probe_detects_tls12_session_id_cache_without_tickets() {
        // Regression: the probe dropped its connection without close_notify,
        // which made OpenSSL mark the session unresumable, so a resuming
        // server was reported as supporting neither mechanism.
        let addr = spawn_resumption_server(4, &[&rustls::version::TLS12], false).await;
        assert_eq!(
            quick_probe_local(addr, crate::protocols::Protocol::TLS12).await,
            (Some(true), Some(false))
        );
    }

    #[tokio::test]
    async fn quick_probe_is_inconclusive_when_the_resumption_connection_fails() {
        // The server issues a resumable session, then stops accepting: the
        // failed resumption attempt is unknown, not "no resumption".
        let addr = spawn_resumption_server(1, &[&rustls::version::TLS12], true).await;
        assert_eq!(
            quick_probe_local(addr, crate::protocols::Protocol::TLS12).await,
            (None, None)
        );
    }

    #[tokio::test]
    async fn quick_probe_reaches_a_server_offering_only_legacy_suites() {
        // Regression: the probe offered OpenSSL's default suites, which leave
        // out anonymous, NULL, IDEA, SEED and DSS suites, so a server offering
        // only those never completed the first handshake and both mechanisms
        // read as unknown.
        use std::io::Read;
        let acceptor = crate::vulnerabilities::test_support::legacy_cipher_acceptor(
            openssl::ssl::SslVersion::TLS1_2,
            "AECDH-AES128-SHA",
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for socket in listener.incoming().take(4).flatten() {
                if let Ok(mut tls) = acceptor.accept(socket) {
                    // The client's close_notify ends the read.
                    let mut drained = Vec::new();
                    drop(tls.read_to_end(&mut drained));
                    drop(tls.shutdown());
                }
            }
        });
        assert_eq!(
            quick_probe_local(addr, crate::protocols::Protocol::TLS12).await,
            (Some(true), Some(true))
        );
    }

    #[tokio::test]
    async fn quick_probe_detects_tls12_tickets() {
        let addr = spawn_resumption_server(4, &[&rustls::version::TLS12], true).await;
        assert_eq!(
            quick_probe_local(addr, crate::protocols::Protocol::TLS12).await,
            (Some(true), Some(true))
        );
    }

    #[tokio::test]
    async fn quick_probe_detects_tls13_tickets_when_the_server_answers_the_trigger() {
        // The ticket wait ends with response data instead of a timeout or EOF.
        let config = resumption_server_config(&[&rustls::version::TLS13]);
        let addr = serve_tls(config, 2, b"HTTP/1.1 200 OK\r\n\r\n").await;
        assert_eq!(
            quick_probe_local(addr, crate::protocols::Protocol::TLS13).await,
            (None, Some(true))
        );
    }

    /// Regression: the ticket column counted TLS 1.3 NewSessionTickets on
    /// every row, so a server issuing no TLS 1.2 tickets (`openssl s_server
    /// -no_ticket`) showed TLS 1.2 tickets "yes", and the TLS 1.3 row showed
    /// the TLS 1.2 session-ID cache. Each row now probes its own protocol.
    #[tokio::test]
    async fn quick_probe_reports_each_protocol_from_its_own_handshakes() {
        let config = resumption_server_config(&[&rustls::version::TLS12, &rustls::version::TLS13]);
        let addr = serve_tls(config, 6, b"HTTP/1.1 200 OK\r\n\r\n").await;
        assert_eq!(
            quick_probe_local(addr, crate::protocols::Protocol::TLS12).await,
            (Some(true), Some(false))
        );
        assert_eq!(
            quick_probe_local(addr, crate::protocols::Protocol::TLS13).await,
            (None, Some(true))
        );
    }

    #[test]
    fn resumption_probe_versions_follow_the_protocol_row() {
        use crate::protocols::Protocol;
        assert_eq!(
            resumption_probe_version(Protocol::SSLv3),
            Some(SslVersion::SSL3)
        );
        assert_eq!(
            resumption_probe_version(Protocol::TLS10),
            Some(SslVersion::TLS1)
        );
        assert_eq!(
            resumption_probe_version(Protocol::TLS11),
            Some(SslVersion::TLS1_1)
        );
        assert_eq!(
            resumption_probe_version(Protocol::TLS12),
            Some(SslVersion::TLS1_2)
        );
        assert_eq!(
            resumption_probe_version(Protocol::TLS13),
            Some(SslVersion::TLS1_3)
        );
        assert_eq!(resumption_probe_version(Protocol::SSLv2), None);
        assert_eq!(resumption_probe_version(Protocol::QUIC), None);
    }

    #[tokio::test]
    async fn session_id_test_reports_an_empty_session_id_as_unsupported() {
        // Without a server session cache the ServerHello carries an empty
        // session ID (RFC 5246 7.4.1.3): there is nothing to resume.
        let mut config = resumption_server_config(&[&rustls::version::TLS12]);
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        let addr = serve_tls(config, 1, b"").await;
        let target = Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap();
        let result = SessionResumptionTester::new(target)
            .test_session_id_reuse()
            .await
            .unwrap();
        assert!(!result.supported);
        assert_eq!(result.session_id_length, Some(0));
        assert_eq!(result.connections_tested, 1);
        assert!(!result.inconclusive);
    }

    #[derive(Clone)]
    struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ticket_wait_logs_the_stage_that_ended_it() {
        let config = resumption_server_config(&[&rustls::version::TLS13]);
        let addr = serve_tls(config, 2, b"").await;
        let captured = Captured(Default::default());
        let writer = captured.clone();
        tokio::task::spawn_blocking(move || {
            let subscriber = tracing_subscriber::fmt()
                .json()
                .with_max_level(tracing::Level::DEBUG)
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish();
            let target = Target::with_ips(
                "localhost".to_string(),
                addr.port(),
                vec![IpAddr::from([127, 0, 0, 1])],
            )
            .unwrap();
            let tester = SessionResumptionTester::new(target);
            let connect = || {
                let connector = tester.build_connector(ResumptionMechanism::Ticket).unwrap();
                let stream = std::net::TcpStream::connect(addr).unwrap();
                connector
                    .configure()
                    .unwrap()
                    .use_server_name_indication(true)
                    .connect("localhost", stream)
                    .unwrap()
            };
            crate::test_tracing::with_subscriber(subscriber, || {
                // A zero wait is not a valid socket timeout.
                let mut stream = connect();
                assert!(read_post_handshake_tickets(&mut stream, Duration::ZERO, None).is_ok());
                close_probe_connection(&mut stream);
                // Nothing can be written once close_notify has been sent.
                let mut stream = connect();
                close_probe_connection(&mut stream);
                // A local write failure is not an alert from the server.
                assert!(
                    read_post_handshake_tickets(&mut stream, Duration::from_secs(1), Some(b"HEAD"))
                        .is_ok()
                );
            });
        })
        .await
        .unwrap();
        let logs = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        let stages: Vec<String> = logs
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|event| event["fields"]["event_name"] == "session_resumption.ticket_wait.ended")
            .map(|event| event["fields"]["stage"].as_str().unwrap().to_string())
            .collect();
        // The failed write still reads what the server sent before it.
        assert_eq!(
            stages,
            ["set_read_timeout", "write_trigger", "read"],
            "{logs}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_refusal_followed_by_a_reset_is_still_read_as_the_refusal() {
        // Regression: a TLS 1.3 server that requires a client certificate
        // sends certificate_required after the client's handshake completed,
        // then resets (it closes with the client's Finished unread). macOS
        // refused the ticket wait's read timeout on the reset socket with
        // EINVAL, and the trigger write failed on it; either ended the wait
        // with Ok, so the refusal read as "no tickets" instead of an
        // unmeasured row.
        use openssl::ssl::SslVerifyMode;
        let mut builder = crate::vulnerabilities::test_support::legacy_cipher_acceptor_builder(
            openssl::ssl::SslVersion::TLS1_3,
            "ALL",
        );
        builder.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
        let acceptor = builder.build();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let target = Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap();
        tokio::task::spawn_blocking(move || {
            let tester = SessionResumptionTester::new(target);
            let triggers: [Option<&[u8]>; 2] = [None, Some(b"HEAD / HTTP/1.1\r\n\r\n")];
            for trigger in triggers {
                let acceptor = acceptor.clone();
                let listener = listener.try_clone().unwrap();
                let server = std::thread::spawn(move || {
                    let (socket, _) = listener.accept().unwrap();
                    let raw = socket.try_clone().unwrap();
                    assert!(acceptor.accept(socket).is_err());
                    socket2::SockRef::from(&raw)
                        .set_linger(Some(Duration::ZERO))
                        .unwrap();
                });
                let connector = tester.build_connector(ResumptionMechanism::Ticket).unwrap();
                let stream = std::net::TcpStream::connect(addr).unwrap();
                let mut stream = connector
                    .configure()
                    .unwrap()
                    .use_server_name_indication(true)
                    .connect("localhost", stream)
                    .unwrap();
                server.join().unwrap();
                crate::utils::test_support::wait_until_disconnected(stream.get_ref());
                let refused =
                    read_post_handshake_tickets(&mut stream, Duration::from_secs(1), trigger);
                assert!(refused.is_err(), "trigger {trigger:?}: {refused:?}");
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn quick_probe_tls13_tickets_are_unknown_when_a_client_certificate_is_required() {
        // Regression: a TLS 1.3 server requiring a client certificate
        // (`openssl s_server -Verify 1`) completes the handshake on the
        // client side, then sends certificate_required instead of tickets.
        // The probe read that as "no tickets" while the TLS 1.2 row, whose
        // handshake fails outright, was correctly "not measured".
        use openssl::ssl::SslVerifyMode;
        let mut builder = crate::vulnerabilities::test_support::legacy_cipher_acceptor_builder(
            openssl::ssl::SslVersion::TLS1_3,
            "ALL",
        );
        builder.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
        let acceptor = builder.build();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for socket in listener.incoming().take(2).flatten() {
                let refused = acceptor.accept(socket);
                assert!(
                    refused.is_err(),
                    "the server must refuse a client without a certificate"
                );
            }
        });
        assert_eq!(
            quick_probe_local(addr, crate::protocols::Protocol::TLS13).await,
            (None, None)
        );
    }

    /// Where the TLS 1.3 server resets its first connection.
    #[derive(Clone, Copy)]
    enum FirstReset {
        /// When the ClientHello arrives.
        Hello,
        /// After the handshake, before any ticket.
        TicketWait,
    }

    /// An OpenSSL TLS 1.3 server issuing tickets, resetting its first
    /// connection at `first` and serving `connections - 1` more.
    fn spawn_tls13_server_resetting_first(first: FirstReset, connections: usize) -> SocketAddr {
        use std::io::Read;
        let builder = || {
            crate::vulnerabilities::test_support::legacy_cipher_acceptor_builder(
                openssl::ssl::SslVersion::TLS1_3,
                "ALL",
            )
        };
        let mut no_tickets = builder();
        no_tickets.set_num_tickets(0).unwrap();
        let no_tickets = no_tickets.build();
        let acceptor = builder().build();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut sockets = listener.incoming().flatten();
            let mut socket = sockets.next().unwrap();
            // SO_LINGER 0 on the socket both handles share: the close resets.
            socket2::SockRef::from(&socket)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
            match first {
                FirstReset::Hello => {
                    let mut hello = [0u8; 5];
                    socket.read_exact(&mut hello).unwrap();
                    drop(socket);
                }
                FirstReset::TicketWait => drop(no_tickets.accept(socket).unwrap()),
            }
            for socket in sockets.take(connections - 1) {
                if let Ok(mut tls) = acceptor.accept(socket) {
                    let mut buffer = [0u8; 512];
                    while matches!(tls.read(&mut buffer), Ok(n) if n > 0) {}
                }
            }
        });
        addr
    }

    /// Regression: a connection limiter's reset during the wait for TLS 1.3
    /// tickets read as a server issuing none ("no tickets"). The reset is
    /// now an error the pacer retries, and the next session has its ticket.
    #[tokio::test]
    async fn quick_probe_retries_a_ticket_wait_the_limiter_reset() {
        for first in [FirstReset::TicketWait, FirstReset::Hello] {
            let addr = spawn_tls13_server_resetting_first(first, 3);
            let _pacer = crate::utils::test_support::fast_backend_pacer(addr);
            assert_eq!(
                quick_probe_local(addr, crate::protocols::Protocol::TLS13).await,
                (None, Some(true))
            );
        }
    }

    /// Without a pacer to retry it, a reset ticket wait leaves tickets
    /// unknown, never "not supported".
    #[tokio::test]
    async fn ticket_test_is_inconclusive_when_the_ticket_wait_is_reset() {
        let addr = spawn_tls13_server_resetting_first(FirstReset::TicketWait, 1);
        let target = Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap();
        let result = SessionResumptionTester::new(target)
            .test_session_ticket()
            .await
            .unwrap();
        assert!(!result.supported);
        assert!(result.inconclusive);
    }

    #[tokio::test]
    async fn quick_probe_detects_tls13_tickets_sent_after_the_handshake() {
        // TLS 1.3 tickets arrive after the handshake and need a read; the
        // TLS 1.3-only server cannot answer the TLS 1.2 session-ID probe.
        let addr = spawn_resumption_server(2, &[&rustls::version::TLS13], false).await;
        assert_eq!(
            quick_probe_local(addr, crate::protocols::Protocol::TLS13).await,
            (None, Some(true))
        );
    }

    #[tokio::test]
    async fn test_session_resumption_against_local_tls() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let (addr, cert_path) = spawn_tls_server(40, false).await;

        let target = Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap();

        let tester = SessionResumptionTester::new(target);
        let result = tester.test().await.unwrap();

        // rustls resumes TLS 1.2 sessions from its cache and TLS 1.3 sessions
        // from tickets by default.
        assert_eq!(result.resumption_support, ResumptionSupport::Full);
        assert_eq!(result.session_id_reuse.reuse_count, 5);
        assert!(result.session_ticket.new_ticket_on_resume);
        assert!(!result.details.is_empty());
        assert!(tester.measure_performance_gain().await.is_ok());

        // Cleanup: Remove the temp cert file
        let _ = std::fs::remove_file(&cert_path);

        // SAFETY: Clean up the environment variable after test completes
        unsafe {
            std::env::remove_var("SSL_CERT_FILE");
        }
    }

    #[tokio::test]
    async fn test_quick_probe_against_local_tls_reports_a_reachable_verdict() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let (addr, cert_path) = spawn_tls_server(2, false).await;
        let target = Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap();

        let outcome = SessionResumptionTester::new(target)
            .quick_probe(crate::protocols::Protocol::TLS12)
            .await;

        // rustls keeps a TLS 1.2 session cache and issues TLS 1.3 tickets by
        // default; the server here accepts only two connections, so the
        // ticket probe cannot connect and stays unknown.
        assert_eq!(outcome, (Some(true), None));
        let _ = std::fs::remove_file(cert_path);
        unsafe {
            std::env::remove_var("SSL_CERT_FILE");
        }
    }

    #[test]
    fn test_session_resumption_result_defaults() {
        let result = SessionResumptionResult {
            session_id_reuse: SessionIdTest {
                supported: false,
                session_id_length: None,
                reuse_successful: false,
                connections_tested: 0,
                reuse_count: 0,
                inconclusive: false,
            },
            session_ticket: SessionTicketTest {
                supported: false,
                ticket_lifetime: None,
                ticket_size: None,
                reuse_successful: false,
                new_ticket_on_resume: false,
                inconclusive: false,
            },
            resumption_support: ResumptionSupport::None,
            inconclusive: false,
            performance_gain: None,
            details: "No resumption".to_string(),
        };

        assert!(!result.session_id_reuse.supported);
        assert!(!result.session_ticket.supported);
        assert!(result.details.contains("No resumption"));
    }

    #[tokio::test]
    async fn test_session_resumption_inactive_target_is_inconclusive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let target = Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap();

        let tester = SessionResumptionTester::new(target);
        let result = tester.test().await.unwrap();

        assert_eq!(result.resumption_support, ResumptionSupport::Unknown);
        assert!(result.inconclusive);
        assert!(result.session_id_reuse.inconclusive);
        assert!(result.session_ticket.inconclusive);
    }

    #[tokio::test]
    async fn test_session_id_probe_exercises_tls12_reuse_attempts() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let (addr, cert_path) = spawn_tls_server(10, true).await;
        let target = Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap();

        let result = SessionResumptionTester::new(target)
            .test_session_id_reuse()
            .await
            .expect("TLS 1.2 session ID probe should complete");

        let _ = std::fs::remove_file(cert_path);
        assert!(result.session_id_length.unwrap_or_default() > 0);
        assert_eq!(result.connections_tested, 5);
    }

    #[tokio::test]
    async fn test_quick_probe_inactive_target_is_unknown() {
        // A closed port can't reach a verdict, so quick_probe must report honest
        // unknowns (None, None) rather than a false "not supported".
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let target = Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap();

        let (caching, tickets) = SessionResumptionTester::new(target)
            .quick_probe(crate::protocols::Protocol::TLS12)
            .await;
        assert_eq!(caching, None);
        assert_eq!(tickets, None);
    }

    #[tokio::test]
    async fn quick_probe_without_resolved_addresses_is_unknown() {
        let target = Target {
            hostname: "example.test".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        };

        assert_eq!(
            SessionResumptionTester::new(target)
                .quick_probe(crate::protocols::Protocol::TLS12)
                .await,
            (None, None)
        );
        let target = Target::with_ips(
            "example.test".to_string(),
            443,
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap();
        assert_eq!(
            SessionResumptionTester::new(target)
                .quick_probe(crate::protocols::Protocol::QUIC)
                .await,
            (None, None)
        );
    }

    #[tokio::test]
    async fn prepare_stream_maps_starttls_negotiation_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            drop(stream);
        });
        let target = Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![IpAddr::from([127, 0, 0, 1])],
        )
        .unwrap();
        let tester = SessionResumptionTester::new(target)
            .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP), None)
            .with_connect_timeout(Duration::from_secs(1));

        let error = tester
            .prepare_stream()
            .await
            .expect_err("closed SMTP greeting should fail STARTTLS negotiation");

        server.await.unwrap();
        assert!(matches!(
            error,
            TlsError::StarttlsError { protocol, .. }
                if protocol == crate::starttls::StarttlsProtocol::SMTP.to_string()
        ));
    }
}
