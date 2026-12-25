// STARTTLS Injection Vulnerability Test
// Tests for command injection during STARTTLS protocol upgrade

use crate::Result;
use crate::constants::TLS_HANDSHAKE_TIMEOUT;
use crate::utils::network::Target;
use tokio::net::TcpStream;

mod imap_probe;
mod pop3_probe;
mod response_analysis;
mod result_analysis;
mod smtp_probe;
mod tls_stage;

pub use result_analysis::StarttlsInjectionResult;
use result_analysis::{StarttlsInjectionProtocol, StarttlsInjectionStatus};

/// Test for STARTTLS injection vulnerabilities
///
/// This vulnerability allows attackers to inject commands before the TLS handshake
/// completes, potentially bypassing authentication or executing arbitrary commands.
///
/// References:
/// - CVE-2011-0411 (Postfix SMTP injection)
/// - "A Real-World Analysis of the STARTTLS Vulnerabilities" (2021)
pub struct StarttlsInjectionTester {
    target: Target,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    /// SNI override (`--sni-name`); `None` derives it from the target hostname.
    sni_hostname: Option<String>,
}

impl StarttlsInjectionTester {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            starttls: None,
            sni_hostname: None,
        }
    }

    /// Send `sni` (from `--sni-name`) instead of the target hostname as SNI
    /// in the TLS handshake that follows STARTTLS.
    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni_hostname = sni;
        self
    }

    fn tls_server_name(&self) -> tls_stage::TlsServerName {
        tls_stage::TlsServerName::new(&self.target.hostname, self.sni_hostname.as_deref())
    }

    /// Use the scan's `--starttls` protocol instead of guessing it from the port.
    pub fn with_starttls(mut self, starttls: Option<crate::starttls::StarttlsProtocol>) -> Self {
        self.starttls = starttls;
        self
    }

    /// Protocol to probe: the explicit `--starttls` one when it has an
    /// injection probe, otherwise the one the port conventionally carries.
    fn injection_protocol(&self) -> Option<StarttlsInjectionProtocol> {
        use crate::starttls::StarttlsProtocol;

        match self.starttls {
            Some(StarttlsProtocol::SMTP) => Some(StarttlsInjectionProtocol::Smtp),
            Some(StarttlsProtocol::IMAP) => Some(StarttlsInjectionProtocol::Imap),
            Some(StarttlsProtocol::POP3) => Some(StarttlsInjectionProtocol::Pop3),
            _ => match self.target.port {
                25 | 587 | 25252 => Some(StarttlsInjectionProtocol::Smtp),
                143 | 21432 => Some(StarttlsInjectionProtocol::Imap),
                110 | 21110 => Some(StarttlsInjectionProtocol::Pop3),
                _ => None,
            },
        }
    }

    async fn connect_for_probe(&self, addr: std::net::SocketAddr) -> Result<Option<TcpStream>> {
        match crate::utils::network::connect_with_timeout(addr, TLS_HANDSHAKE_TIMEOUT, None).await {
            Ok(stream) => Ok(Some(stream)),
            Err(error) => {
                // Nothing was learned about the server: the caller reports
                // the probe as inconclusive.
                log_connect_failed(&error);
                Ok(None)
            }
        }
    }

    /// Test SMTP STARTTLS injection
    pub async fn test_smtp_injection(&self) -> Result<bool> {
        Ok(matches!(
            self.test_smtp_injection_status().await?,
            StarttlsInjectionStatus::Vulnerable
        ))
    }

    async fn test_smtp_injection_status(&self) -> Result<StarttlsInjectionStatus> {
        self.probe_status(StarttlsInjectionProtocol::Smtp).await
    }

    /// Test IMAP STARTTLS injection
    pub async fn test_imap_injection(&self) -> Result<bool> {
        Ok(matches!(
            self.test_imap_injection_status().await?,
            StarttlsInjectionStatus::Vulnerable
        ))
    }

    async fn test_imap_injection_status(&self) -> Result<StarttlsInjectionStatus> {
        self.probe_status(StarttlsInjectionProtocol::Imap).await
    }

    /// Test POP3 STARTTLS injection
    pub async fn test_pop3_injection(&self) -> Result<bool> {
        Ok(matches!(
            self.test_pop3_injection_status().await?,
            StarttlsInjectionStatus::Vulnerable
        ))
    }

    async fn test_pop3_injection_status(&self) -> Result<StarttlsInjectionStatus> {
        self.probe_status(StarttlsInjectionProtocol::Pop3).await
    }

    /// Run the `protocol` probe and, while the backend throttles (a reset is
    /// then a connection limiter's, see `crate::utils::backend_pacer`), run
    /// it again. A conversation still cut short by a reset is inconclusive,
    /// never "not vulnerable" from a partial reply.
    async fn probe_status(
        &self,
        protocol: StarttlsInjectionProtocol,
    ) -> Result<StarttlsInjectionStatus> {
        let addr = self
            .target
            .socket_addrs()
            .first()
            .copied()
            .ok_or(crate::TlsError::NoSocketAddresses)?;
        let outcome = crate::utils::backend_pacer::retry_resets(addr, status_run, || {
            self.probe_session(addr, protocol)
        })
        .await;
        match outcome {
            Err(error) if crate::utils::backend_pacer::is_connection_reset(&error) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "vulnerability.starttls_injection.reset", protocol = protocol.name(), error_code = error.observability_code(), outcome = "inconclusive", "Server reset the STARTTLS injection probe before its reply was complete");
                Ok(StarttlsInjectionStatus::Inconclusive)
            }
            outcome => outcome,
        }
    }

    /// Run the probe once its session is taken. A session the server turns
    /// away (a `421` greeting, a `454` to STARTTLS, a greeting or reply that
    /// does not come in time before the go-ahead) after it took sessions of
    /// this scan is throttling, as in every STARTTLS exchange of the scan
    /// (`negotiate_starttls_paced`): the probe runs again after the shared
    /// pause, and a server that then blocks the client leaves it
    /// inconclusive (a refused control probe re-arms the block at once). A
    /// server that never took a session refuses STARTTLS: nothing is
    /// upgraded, so nothing can be injected; one that did not answer in time
    /// leaves the probe inconclusive.
    async fn probe_session(
        &self,
        addr: std::net::SocketAddr,
        protocol: StarttlsInjectionProtocol,
    ) -> Result<StarttlsInjectionStatus> {
        use crate::utils::backend_pacer::SessionRefusal;
        let Some(pacer) = crate::utils::backend_pacer::for_addr(addr) else {
            return self
                .probe_once(addr, protocol, &mut false)
                .await
                .map(refusal_answer);
        };
        // The session was opened again at once after a refusal (see
        // `SessionRefusal::RetryNow`).
        let mut retried_now = false;
        loop {
            let generation = pacer.session_generation();
            let mut upgraded = false;
            let outcome = self.probe_once(addr, protocol, &mut upgraded).await;
            // The server took the session (lifting a block whose control
            // probe this was) when it agreed to STARTTLS, whatever the TLS
            // stage then met (a failed handshake, a reset), or answered
            // without offering it.
            let taken = upgraded
                || outcome.as_ref().is_ok_and(|status| {
                    matches!(
                        status,
                        StarttlsInjectionStatus::Vulnerable
                            | StarttlsInjectionStatus::NotVulnerable
                    )
                });
            if retried_now {
                pacer.quick_retry_settled(taken);
            }
            if taken {
                pacer.session_taken();
            }
            let status = outcome?;
            if !matches!(
                status,
                StarttlsInjectionStatus::SessionRefused
                    | StarttlsInjectionStatus::SessionUnanswered
            ) {
                return Ok(status);
            }
            let refusal = if retried_now {
                pacer.session_refused_again(generation)
            } else {
                pacer.session_refused(generation)
            };
            retried_now = refusal == SessionRefusal::RetryNow;
            match refusal {
                SessionRefusal::NotThrottling => return Ok(refusal_answer(status)),
                SessionRefusal::Blocked => {
                    #[rustfmt::skip]
                    tracing::debug!(event_name = "vulnerability.starttls_injection.blocked", protocol = protocol.name(), outcome = "inconclusive", "Server blocks this client's sessions; the STARTTLS injection probe has no answer");
                    return Ok(StarttlsInjectionStatus::Inconclusive);
                }
                SessionRefusal::Retry | SessionRefusal::RetryNow => {
                    #[rustfmt::skip]
                    tracing::debug!(event_name = "vulnerability.starttls_injection.session_refused", protocol = protocol.name(), outcome = "retrying", "Server turned the STARTTLS injection probe's session away; running it again after the shared pause");
                }
            }
        }
    }

    /// One run of the probe; `upgraded` is set once the server agrees to
    /// STARTTLS.
    async fn probe_once(
        &self,
        addr: std::net::SocketAddr,
        protocol: StarttlsInjectionProtocol,
        upgraded: &mut bool,
    ) -> Result<StarttlsInjectionStatus> {
        let Some(stream) = self.connect_for_probe(addr).await? else {
            return Ok(StarttlsInjectionStatus::Inconclusive);
        };
        let server_name = self.tls_server_name();
        match protocol {
            StarttlsInjectionProtocol::Smtp => {
                smtp_probe::test_command_injection(stream, &server_name, upgraded).await
            }
            StarttlsInjectionProtocol::Imap => {
                imap_probe::test_command_injection(stream, &server_name, upgraded).await
            }
            StarttlsInjectionProtocol::Pop3 => {
                pop3_probe::test_command_injection(stream, &server_name, upgraded).await
            }
        }
    }

    /// Test all STARTTLS injection vectors
    pub async fn test_all(&self) -> Result<StarttlsInjectionResult> {
        let mut result = result_analysis::empty_result();

        let Some(protocol) = self.injection_protocol() else {
            // Neither --starttls nor the port names an SMTP/IMAP/POP3 service.
            result_analysis::record_nonstandard_port(&mut result, self.target.port);
            return Ok(result);
        };
        let status = self.probe_status(protocol).await;
        record_probe_result(&mut result, protocol, status);

        Ok(result)
    }
}

/// How one run of an injection probe ended, for
/// [`crate::utils::backend_pacer::retry_resets`]: an inconclusive run got
/// no answer.
fn status_run(outcome: &Result<StarttlsInjectionStatus>) -> crate::utils::backend_pacer::ProbeRun {
    use crate::utils::backend_pacer::ProbeRun;
    match outcome {
        Err(error) if crate::utils::backend_pacer::is_connection_reset(error) => ProbeRun::Reset,
        Ok(StarttlsInjectionStatus::Inconclusive) | Err(_) => ProbeRun::Failed,
        Ok(_) => ProbeRun::Answered,
    }
}

/// A session turned away that is not throttling: a refused one upgraded
/// nothing, an unanswered one gave no answer.
fn refusal_answer(status: StarttlsInjectionStatus) -> StarttlsInjectionStatus {
    match status {
        StarttlsInjectionStatus::SessionRefused => StarttlsInjectionStatus::NotVulnerable,
        StarttlsInjectionStatus::SessionUnanswered => StarttlsInjectionStatus::Inconclusive,
        status => status,
    }
}

fn log_connect_failed(error: &crate::TlsError) {
    #[rustfmt::skip]
    tracing::warn!(event_name = "vulnerability.starttls_injection.connect_failed", error_code = error.observability_code(), outcome = "inconclusive", "Connection for the STARTTLS injection probe failed");
}

fn record_probe_result(
    result: &mut StarttlsInjectionResult,
    protocol: StarttlsInjectionProtocol,
    status: Result<StarttlsInjectionStatus>,
) {
    match status {
        Ok(status) => result_analysis::record_probe_status(result, protocol, status),
        Err(error) => result_analysis::record_probe_error(result, protocol, &error),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn start_scripted_server(greeting: &'static [u8], responses: Vec<&'static [u8]>) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test assertion should succeed");
        let port = listener
            .local_addr()
            .expect("test assertion should succeed")
            .port();

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket.write_all(greeting).await;
                let mut buf = [0u8; 4096];

                for response in responses {
                    let _ = socket.read(&mut buf).await;
                    let _ = socket.write_all(response).await;
                }
            }
        });

        port
    }

    fn loopback_target(port: u16) -> Target {
        Target::with_ips(
            "127.0.0.1".to_string(),
            port,
            vec!["127.0.0.1".parse().expect("valid IP")],
        )
        .expect("test assertion should succeed")
    }

    fn loopback_tester(port: u16) -> StarttlsInjectionTester {
        StarttlsInjectionTester::new(loopback_target(port))
    }

    async fn assert_smtp_injection(responses: Vec<&'static [u8]>, expected: bool) {
        let port = start_scripted_server(b"220 smtp.example\r\n", responses).await;
        let vulnerable = loopback_tester(port)
            .test_smtp_injection()
            .await
            .expect("test assertion should succeed");
        assert_eq!(vulnerable, expected);
    }

    async fn assert_imap_injection(responses: Vec<&'static [u8]>, expected: bool) {
        let port = start_scripted_server(b"* OK IMAP4rev1\r\n", responses).await;
        let vulnerable = loopback_tester(port)
            .test_imap_injection()
            .await
            .expect("test assertion should succeed");
        assert_eq!(vulnerable, expected);
    }

    async fn assert_pop3_injection(responses: Vec<&'static [u8]>, expected: bool) {
        let port = start_scripted_server(b"+OK POP3 server\r\n", responses).await;
        let vulnerable = loopback_tester(port)
            .test_pop3_injection()
            .await
            .expect("test assertion should succeed");
        assert_eq!(vulnerable, expected);
    }

    async fn inactive_loopback_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        port
    }

    #[tokio::test]
    async fn test_smtp_injection_vulnerable() {
        assert_smtp_injection(
            vec![
                b"250-smtp.example\r\n250 STARTTLS\r\n",
                b"220 Ready to start TLS\r\n250 OK\r\n",
            ],
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn test_smtp_injection_reads_split_multiline_response() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket
                .write_all(b"220-mail.example.com ESMTP Postfix\r\n")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            socket.write_all(b"220 ready\r\n").await.unwrap();

            let mut buf = vec![0u8; 128];
            let _ = socket.read(&mut buf).await.unwrap();

            socket.write_all(b"250-mail.example.com\r\n").await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            socket.write_all(b"250 STARTTLS\r\n").await.unwrap();

            let _ = socket.read(&mut buf).await.unwrap();
            socket
                .write_all(b"220 Ready to start TLS\r\n")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            socket.write_all(b"250 OK\r\n").await.unwrap();
        });

        let target = Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .unwrap();
        let tester = StarttlsInjectionTester::new(target);

        let status = tester.test_smtp_injection_status().await.unwrap();
        server.await.unwrap();

        assert_eq!(status, StarttlsInjectionStatus::Vulnerable);
    }

    #[tokio::test]
    async fn test_imap_injection_reads_split_capability_response() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(b"* OK IMAP4rev1\r\n").await.unwrap();
            let mut buf = [0u8; 128];
            let _ = socket.read(&mut buf).await.unwrap();
            socket.write_all(b"* CAPABILITY IMAP4rev1 ").await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            socket.write_all(b"STARTTLS\r\na001 OK\r\n").await.unwrap();
            let _ = socket.read(&mut buf).await.unwrap();
            socket
                .write_all(b"a002 OK Begin TLS\r\na003 OK LOGIN\r\n")
                .await
                .unwrap();
        });

        let tester = loopback_tester(port);
        let status = tester.test_imap_injection_status().await.unwrap();
        server.await.unwrap();

        assert_eq!(status, StarttlsInjectionStatus::Vulnerable);
    }

    #[tokio::test]
    async fn test_pop3_injection_reads_split_capability_response() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(b"+OK POP3 server\r\n").await.unwrap();
            let mut buf = [0u8; 128];
            let _ = socket.read(&mut buf).await.unwrap();
            socket.write_all(b"+OK CAPA\r\nST").await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            socket.write_all(b"LS\r\n.\r\n").await.unwrap();
            let _ = socket.read(&mut buf).await.unwrap();
            socket.write_all(b"+OK STLS\r\n+OK USER\r\n").await.unwrap();
        });

        let tester = loopback_tester(port);
        let status = tester.test_pop3_injection_status().await.unwrap();
        server.await.unwrap();

        assert_eq!(status, StarttlsInjectionStatus::Vulnerable);
    }

    #[tokio::test]
    async fn test_smtp_injection_not_vulnerable() {
        assert_smtp_injection(
            vec![b"250-smtp.example\r\n250 STARTTLS\r\n", b"220 Ready\r\n"],
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn test_smtp_injection_refused_starttls_is_not_vulnerable() {
        let port = start_scripted_server(
            b"220 smtp.example\r\n",
            vec![
                b"250 smtp.example\r\n",
                b"454 TLS not available\r\n503 Bad sequence of commands\r\n",
            ],
        )
        .await;
        let status = loopback_tester(port)
            .test_smtp_injection_status()
            .await
            .expect("probe should return a status");
        assert_eq!(status, StarttlsInjectionStatus::NotVulnerable);
    }

    #[tokio::test]
    async fn test_smtp_injection_rejected_greeting_is_not_vulnerable() {
        let port = start_scripted_server(b"554 service unavailable\r\n", Vec::new()).await;
        let status = loopback_tester(port)
            .test_smtp_injection_status()
            .await
            .expect("probe should return a status");
        assert_eq!(status, StarttlsInjectionStatus::NotVulnerable);
    }

    #[tokio::test]
    async fn test_smtp_injection_inconclusive_when_greeting_is_missing() {
        let port = start_scripted_server(b"", Vec::new()).await;
        let status = loopback_tester(port)
            .test_smtp_injection_status()
            .await
            .expect("probe should return a status");
        assert_eq!(status, StarttlsInjectionStatus::Inconclusive);
    }

    #[tokio::test]
    async fn test_smtp_injection_inconclusive_when_ehlo_response_is_missing() {
        let port = start_scripted_server(b"220 smtp.example\r\n", vec![b""]).await;
        let status = loopback_tester(port)
            .test_smtp_injection_status()
            .await
            .expect("probe should return a status");
        assert_eq!(status, StarttlsInjectionStatus::Inconclusive);
    }

    #[tokio::test]
    async fn test_smtp_injection_inconclusive_when_probe_has_no_response() {
        let port =
            start_scripted_server(b"220 smtp.example\r\n", vec![b"250 hello\r\n", b""]).await;
        let status = loopback_tester(port)
            .test_smtp_injection_status()
            .await
            .expect("probe should return a status");
        assert_eq!(status, StarttlsInjectionStatus::Inconclusive);
    }

    #[tokio::test]
    async fn test_imap_injection_vulnerable() {
        assert_imap_injection(
            vec![
                b"* CAPABILITY IMAP4rev1 STARTTLS\r\na001 OK\r\n",
                b"a002 OK Begin TLS\r\na003 OK LOGIN\r\n",
            ],
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn test_imap_starttls_capability_is_case_insensitive() {
        assert_imap_injection(
            vec![
                b"* CAPABILITY IMAP4rev1 starttls\r\na001 OK\r\n",
                b"a002 OK Begin TLS\r\na003 OK LOGIN\r\n",
            ],
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn test_imap_injection_is_inconclusive_without_greeting() {
        let port = start_scripted_server(b"", vec![]).await;

        assert_eq!(
            loopback_tester(port)
                .test_imap_injection_status()
                .await
                .unwrap(),
            StarttlsInjectionStatus::Inconclusive
        );
    }

    #[tokio::test]
    async fn test_imap_injection_rejects_non_ok_greeting() {
        let port = start_scripted_server(b"* BYE maintenance\r\n", vec![]).await;

        assert_eq!(
            loopback_tester(port)
                .test_imap_injection_status()
                .await
                .unwrap(),
            StarttlsInjectionStatus::NotVulnerable
        );
    }

    #[tokio::test]
    async fn test_imap_injection_is_inconclusive_without_capability_response() {
        let port = start_scripted_server(b"* OK IMAP4rev1\r\n", vec![b""]).await;

        assert_eq!(
            loopback_tester(port)
                .test_imap_injection_status()
                .await
                .unwrap(),
            StarttlsInjectionStatus::Inconclusive
        );
    }

    #[tokio::test]
    async fn test_imap_injection_rejects_capability_without_starttls() {
        let port =
            start_scripted_server(b"* OK IMAP4rev1\r\n", vec![b"* CAPABILITY IMAP4rev1\r\n"]).await;

        assert_eq!(
            loopback_tester(port)
                .test_imap_injection_status()
                .await
                .unwrap(),
            StarttlsInjectionStatus::NotVulnerable
        );
    }

    #[tokio::test]
    async fn test_imap_injection_is_inconclusive_without_starttls_response() {
        let port = start_scripted_server(
            b"* OK IMAP4rev1\r\n",
            vec![b"* CAPABILITY IMAP4rev1 STARTTLS\r\n"],
        )
        .await;

        assert_eq!(
            loopback_tester(port)
                .test_imap_injection_status()
                .await
                .unwrap(),
            StarttlsInjectionStatus::Inconclusive
        );
    }

    /// Plaintext exchange as scripted, then a real TLS handshake; inside TLS
    /// the server sends `tls_reply` (a CVE-2011-0411 server answering the
    /// command pipelined behind STARTTLS) or nothing. The server returns the
    /// ClientHello record it received.
    fn start_tls_scripted_server(
        greeting: &'static [u8],
        responses: Vec<&'static [u8]>,
        tls_reply: Option<&'static [u8]>,
    ) -> (u16, std::thread::JoinHandle<Vec<u8>>) {
        let acceptor = crate::vulnerabilities::test_support::tls12_acceptor(false);
        start_tls_scripted_server_with(acceptor, greeting, responses, tls_reply)
    }

    /// `start_tls_scripted_server` with the given TLS acceptor.
    fn start_tls_scripted_server_with(
        acceptor: openssl::ssl::SslAcceptor,
        greeting: &'static [u8],
        responses: Vec<&'static [u8]>,
        tls_reply: Option<&'static [u8]>,
    ) -> (u16, std::thread::JoinHandle<Vec<u8>>) {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(greeting).unwrap();
            let mut buf = [0u8; 4096];
            for response in responses {
                let _ = stream.read(&mut buf).unwrap();
                stream.write_all(response).unwrap();
            }
            let client_hello = peek_client_hello(&stream);
            let mut tls = acceptor
                .accept(stream)
                .expect("TLS handshake after STARTTLS");
            if let Some(reply) = tls_reply {
                tls.write_all(reply).unwrap();
            }
            // Keep the session open until the client is done.
            let _ = tls.read(&mut buf);
            client_hello
        });
        (port, server)
    }

    /// The first TLS record on `stream`, left unread for the TLS acceptor.
    fn peek_client_hello(stream: &std::net::TcpStream) -> Vec<u8> {
        let mut record = vec![0u8; 16 * 1024];
        loop {
            let peeked = stream.peek(&mut record).unwrap();
            if peeked >= 5 && peeked >= 5 + usize::from(u16::from_be_bytes([record[3], record[4]]))
            {
                record.truncate(peeked);
                return record;
            }
        }
    }

    /// Regression: the TLS handshake after STARTTLS ignored `--sni-name` and
    /// presented the target hostname, so an SNI-routed mail server answered
    /// from the wrong virtual host.
    #[tokio::test]
    async fn test_tls_stage_sends_the_sni_override() {
        let contains = |hello: &[u8], name: &[u8]| hello.windows(name.len()).any(|w| w == name);
        for (sni, expected) in [(None, false), (Some("mail.example.net"), true)] {
            let (port, server) = start_tls_scripted_server(
                b"220 mail ESMTP\r\n",
                vec![b"250-mail\r\n250 STARTTLS\r\n", b"220 Ready\r\n"],
                None,
            );
            let status = loopback_tester(port)
                .with_sni(sni.map(str::to_string))
                .test_smtp_injection_status()
                .await
                .unwrap();
            let client_hello = server.join().unwrap();

            assert_eq!(status, StarttlsInjectionStatus::NotVulnerable);
            assert_eq!(
                contains(&client_hello, b"mail.example.net"),
                expected,
                "{sni:?}"
            );
        }
    }

    /// Regression: a vulnerable server answers the injected command inside
    /// TLS, after the upgrade, which the plaintext-only probe never saw.
    #[tokio::test]
    async fn test_injected_command_answered_inside_tls_is_vulnerable() {
        type Case = (u16, &'static [u8], Vec<&'static [u8]>, &'static [u8]);
        let cases: [Case; 3] = [
            (
                25,
                b"220 mail ESMTP\r\n",
                vec![b"250-mail\r\n250 STARTTLS\r\n", b"220 Ready\r\n"],
                b"250 2.1.0 Ok\r\n",
            ),
            (
                143,
                b"* OK IMAP4rev1\r\n",
                vec![
                    b"* CAPABILITY IMAP4rev1 STARTTLS\r\n",
                    b"a002 OK Begin TLS\r\n",
                ],
                b"a003 NO LOGIN failed\r\n",
            ),
            (
                110,
                b"+OK POP3\r\n",
                vec![b"+OK CAPA\r\nSTLS\r\n.\r\n", b"+OK Begin TLS\r\n"],
                b"+OK\r\n",
            ),
        ];
        for (service_port, greeting, responses, reply) in cases {
            for (tls_reply, expected) in [
                (Some(reply), StarttlsInjectionStatus::Vulnerable),
                (None, StarttlsInjectionStatus::NotVulnerable),
            ] {
                let (port, server) =
                    start_tls_scripted_server(greeting, responses.clone(), tls_reply);
                let tester = loopback_tester(port);
                let status = match service_port {
                    25 => tester.test_smtp_injection_status().await,
                    143 => tester.test_imap_injection_status().await,
                    _ => tester.test_pop3_injection_status().await,
                }
                .unwrap();
                server.join().unwrap();

                assert_eq!(status, expected, "port {service_port}, reply {tls_reply:?}");
            }
        }
    }

    /// Regression: the TLS stage used OpenSSL's default client policy, so a
    /// mail server offering only legacy suites (TLS 1.0, anonymous or SHA-1
    /// suites, a 1024-bit DH group) failed the handshake locally and a server
    /// answering the injected command came out inconclusive.
    #[tokio::test]
    async fn test_injected_command_on_legacy_only_server_is_vulnerable() {
        let acceptor = crate::vulnerabilities::test_support::legacy_cipher_acceptor(
            openssl::ssl::SslVersion::TLS1,
            "AECDH-AES128-SHA",
        );
        let (port, server) = start_tls_scripted_server_with(
            acceptor,
            b"220 mail ESMTP\r\n",
            vec![b"250-mail\r\n250 STARTTLS\r\n", b"220 Ready\r\n"],
            Some(b"250 2.1.0 Ok\r\n"),
        );
        let status = loopback_tester(port)
            .test_smtp_injection_status()
            .await
            .unwrap();

        assert_eq!(status, StarttlsInjectionStatus::Vulnerable);
        server.join().unwrap();
    }

    /// Reset `stream` (SO_LINGER 0 close) once the client had time to read
    /// what was sent.
    fn reset_after_a_pause(stream: std::net::TcpStream) {
        std::thread::sleep(Duration::from_millis(150));
        socket2::SockRef::from(&stream)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
    }

    /// A server that sends `greeting` and answers each client command with
    /// the next of `replies`, then resets the connection on the following
    /// command, or after a while when the client sends none (it waits for
    /// the rest of a cut reply), or, without a greeting, before saying
    /// anything.
    fn resetting_server(
        greeting: Option<&'static [u8]>,
        replies: Vec<&'static [u8]>,
    ) -> (u16, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 512];
            if let Some(greeting) = greeting {
                stream.write_all(greeting).unwrap();
                for reply in replies {
                    let _ = stream.read(&mut buf).unwrap();
                    stream.write_all(reply).unwrap();
                }
                stream
                    .set_read_timeout(Some(Duration::from_millis(300)))
                    .unwrap();
                // No command arrives when the client waits for more reply.
                let _ = stream.read(&mut buf);
            }
            reset_after_a_pause(stream);
        });
        (port, server)
    }

    /// Regression: a reset that cut the server's reply short read as not
    /// vulnerable: a POP3 CAPA listing cut before its STLS line ("no STLS"),
    /// or the answer inside TLS cut by the reset ("no reply"). A reset at
    /// any step of the conversation is inconclusive now.
    #[tokio::test]
    async fn a_reset_that_cuts_the_reply_short_is_no_verdict() {
        use std::io::{Read, Write};
        type Case = (
            StarttlsInjectionProtocol,
            Option<&'static [u8]>,
            Vec<&'static [u8]>,
        );
        let smtp: &[u8] = b"220 mail ESMTP\r\n";
        let imap: &[u8] = b"* OK IMAP4rev1\r\n";
        let pop3: &[u8] = b"+OK POP3 server\r\n";
        let cases: Vec<Case> = vec![
            (StarttlsInjectionProtocol::Smtp, None, vec![]),
            (StarttlsInjectionProtocol::Smtp, Some(smtp), vec![]),
            (
                StarttlsInjectionProtocol::Smtp,
                Some(smtp),
                vec![b"250 STARTTLS\r\n"],
            ),
            (StarttlsInjectionProtocol::Imap, None, vec![]),
            (StarttlsInjectionProtocol::Imap, Some(imap), vec![]),
            (
                StarttlsInjectionProtocol::Imap,
                Some(imap),
                vec![b"* CAPABILITY IMAP4rev1 STARTTLS\r\n"],
            ),
            (StarttlsInjectionProtocol::Pop3, None, vec![]),
            (StarttlsInjectionProtocol::Pop3, Some(pop3), vec![]),
            // The CAPA listing cut before its STLS line.
            (
                StarttlsInjectionProtocol::Pop3,
                Some(pop3),
                vec![b"+OK CAPA\r\nTOP\r\n"],
            ),
            (
                StarttlsInjectionProtocol::Pop3,
                Some(pop3),
                vec![b"+OK CAPA\r\nSTLS\r\n.\r\n"],
            ),
        ];
        for (protocol, greeting, replies) in cases {
            let (port, server) = resetting_server(greeting, replies);
            let status = loopback_tester(port).probe_status(protocol).await.unwrap();
            server.join().unwrap();
            assert_eq!(
                status,
                StarttlsInjectionStatus::Inconclusive,
                "{} reset after {greeting:?}",
                protocol.name()
            );
        }

        let acceptor = crate::vulnerabilities::test_support::tls12_acceptor(false);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(b"220 mail ESMTP\r\n").unwrap();
            let mut buf = [0u8; 512];
            for reply in [&b"250-mail\r\n250 STARTTLS\r\n"[..], b"220 Ready\r\n"] {
                let _ = stream.read(&mut buf).unwrap();
                stream.write_all(reply).unwrap();
            }
            let tls = acceptor.accept(stream).expect("TLS handshake");
            reset_after_a_pause(tls.get_ref().try_clone().unwrap());
        });
        let status = loopback_tester(port)
            .test_smtp_injection_status()
            .await
            .unwrap();
        server.join().unwrap();
        assert_eq!(status, StarttlsInjectionStatus::Inconclusive);
    }

    /// A conversation a connection limiter reset is run again after the
    /// pacer's pause, and the answer decides.
    #[tokio::test]
    async fn a_throttled_reset_conversation_is_run_again() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let pacer = crate::utils::test_support::fast_backend_pacer(addr);
        let server = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(b"220 mail ESMTP\r\n").unwrap();
            let _ = stream.read(&mut buf).unwrap();
            socket2::SockRef::from(&stream)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
            drop(stream);
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(b"220 mail ESMTP\r\n").unwrap();
            for reply in [
                &b"250-mail\r\n250 STARTTLS\r\n"[..],
                b"454 TLS not available\r\n",
            ] {
                let _ = stream.read(&mut buf).unwrap();
                stream.write_all(reply).unwrap();
            }
        });
        let status = loopback_tester(addr.port())
            .test_smtp_injection_status()
            .await
            .unwrap();
        server.join().unwrap();
        assert_eq!(status, StarttlsInjectionStatus::NotVulnerable);
        assert_eq!(
            pacer.verdict(),
            crate::utils::backend_pacer::ResetVerdict::Throttling
        );
    }

    /// Regression: the probe left the server's agreement to STARTTLS
    /// unreported when its TLS stage then failed (inconclusive), so a block
    /// whose control probe it was stayed in force until the probe's lease
    /// ran out and was then re-armed for twice as long, although the server
    /// had taken the session.
    #[tokio::test]
    async fn a_control_probe_the_server_upgraded_lifts_the_block() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let pacer = crate::utils::test_support::fast_backend_pacer(addr);
        pacer.set_sessions_blocked(true);
        // The block cools down: the next connection is its control probe.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let server = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(b"220 mail ESMTP\r\n").unwrap();
            let _ = stream.read(&mut buf).unwrap();
            stream.write_all(b"250 mail\r\n").unwrap();
            let _ = stream.read(&mut buf).unwrap();
            stream.write_all(b"220 ready\r\nnot smtp\r\n").unwrap();
            // The ClientHello is answered with something that is not TLS.
            let _ = stream.read(&mut buf).unwrap();
            stream
                .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                .unwrap();
            std::thread::sleep(Duration::from_millis(100));
        });
        let status = loopback_tester(addr.port())
            .test_smtp_injection_status()
            .await
            .unwrap();
        server.join().unwrap();
        assert_eq!(status, StarttlsInjectionStatus::Inconclusive);
        assert!(!pacer.sessions_blocked());
    }

    /// Regression: a `421` greeting or a `454` to STARTTLS from a backend
    /// that took sessions of this scan (its session limit, its TLS session
    /// rate) read as "not vulnerable", and a server blocking the client
    /// answered the probe with a verdict. The refusal is now throttling, as
    /// in every STARTTLS exchange of the scan: the probe runs again after the
    /// pause and the answer decides; a block leaves it inconclusive.
    #[tokio::test]
    async fn a_session_refused_by_a_throttling_backend_is_probed_again() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let pacer = crate::utils::test_support::fast_backend_pacer(addr);
        pacer.session_taken();
        let server = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(b"421 too many connections\r\n").unwrap();
            drop(stream);
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(b"220 mail ESMTP\r\n").unwrap();
            let _ = stream.read(&mut buf).unwrap();
            stream.write_all(b"250 mail\r\n").unwrap();
            let _ = stream.read(&mut buf).unwrap();
            stream
                .write_all(b"454 too many new TLS sessions\r\n503 bad sequence\r\n")
                .unwrap();
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(b"220 mail ESMTP\r\n").unwrap();
            let _ = stream.read(&mut buf).unwrap();
            stream.write_all(b"250 mail\r\n").unwrap();
            let _ = stream.read(&mut buf).unwrap();
            stream.write_all(b"220 ready\r\n250 sender ok\r\n").unwrap();
        });
        let status = loopback_tester(addr.port())
            .test_smtp_injection_status()
            .await
            .unwrap();
        server.join().unwrap();
        assert_eq!(status, StarttlsInjectionStatus::Vulnerable);
        assert_eq!(pacer.refused_sessions(), 2);

        // A server that keeps turning the sessions away blocks the client.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let pacer = crate::utils::test_support::fast_backend_pacer(addr);
        pacer.session_taken();
        let server = std::thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                stream.write_all(b"421 too many connections\r\n").unwrap();
            }
        });
        let status = loopback_tester(addr.port())
            .test_smtp_injection_status()
            .await
            .unwrap();
        server.join().unwrap();
        assert_eq!(status, StarttlsInjectionStatus::Inconclusive);
        assert!(pacer.sessions_blocked());

        // Without a session taken, the refused greeting is the answer.
        let port = start_scripted_server(b"421 down\r\n", Vec::new()).await;
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let _pacer = crate::utils::test_support::fast_backend_pacer(addr);
        let status = loopback_tester(port)
            .test_smtp_injection_status()
            .await
            .unwrap();
        assert_eq!(status, StarttlsInjectionStatus::NotVulnerable);
    }

    /// On a backend whose refusals do not depend on the rate (a share of
    /// sessions turned away whatever the pace), a refused probe session is
    /// opened again at once, and its outcome is reported to the pacer.
    #[tokio::test]
    async fn a_rate_independent_refusal_is_probed_again_at_once() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let pacer = crate::utils::test_support::fast_backend_pacer(addr);
        pacer.session_taken();
        pacer.set_rate_independent();
        let server = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            // The refusal, and the retry opened at once (which then waits
            // for the cooldown).
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                stream.write_all(b"421 too many connections\r\n").unwrap();
            }
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(b"220 mail ESMTP\r\n").unwrap();
            let _ = stream.read(&mut buf).unwrap();
            stream.write_all(b"250 mail\r\n").unwrap();
            let _ = stream.read(&mut buf).unwrap();
            stream.write_all(b"220 ready\r\n250 sender ok\r\n").unwrap();
        });
        let status = loopback_tester(addr.port())
            .test_smtp_injection_status()
            .await
            .unwrap();
        server.join().unwrap();
        assert_eq!(status, StarttlsInjectionStatus::Vulnerable);
        assert_eq!(pacer.refused_sessions(), 2);
    }

    /// Regression: a greeting that did not come in time from a backend that
    /// took sessions of this scan was inconclusive and never reported to the
    /// pacer, so the probe was not run again after the cooldown, and a block
    /// whose control probe it was stayed until the probe's lease expired.
    /// No greeting in time is a session turned away, as in
    /// `negotiate_starttls_paced`.
    #[tokio::test]
    async fn a_session_unanswered_by_a_throttling_backend_is_probed_again() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let pacer = crate::utils::test_support::fast_backend_pacer(addr);
        pacer.session_taken();
        let server = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            // Silent past the probe's greeting timeout.
            let (silent, _) = listener.accept().unwrap();
            let (mut stream, _) = listener.accept().unwrap();
            drop(silent);
            stream.write_all(b"220 mail ESMTP\r\n").unwrap();
            let _ = stream.read(&mut buf).unwrap();
            stream.write_all(b"250 mail\r\n").unwrap();
            let _ = stream.read(&mut buf).unwrap();
            stream.write_all(b"220 ready\r\n250 sender ok\r\n").unwrap();
        });
        let status = loopback_tester(addr.port())
            .test_smtp_injection_status()
            .await
            .unwrap();
        assert_eq!(status, StarttlsInjectionStatus::Vulnerable);
        server.join().unwrap();
        assert_eq!(pacer.refused_sessions(), 1);

        // A control probe the server does not answer re-arms the block now.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let pacer = crate::utils::test_support::fast_backend_pacer(addr);
        pacer.set_sessions_blocked(true);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            drop(stream);
        });
        let status = loopback_tester(addr.port())
            .test_imap_injection_status()
            .await
            .unwrap();
        server.join().unwrap();
        assert_eq!(status, StarttlsInjectionStatus::Inconclusive);
        assert!(pacer.refuses_sessions());

        // Without a session taken, no greeting is no answer.
        let port = start_scripted_server(b"", Vec::new()).await;
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let _pacer = crate::utils::test_support::fast_backend_pacer(addr);
        let status = loopback_tester(port)
            .test_pop3_injection_status()
            .await
            .unwrap();
        assert_eq!(status, StarttlsInjectionStatus::Inconclusive);
    }

    #[tokio::test]
    async fn test_imap_injection_starttls_accepted_then_closed_is_inconclusive() {
        let port = start_scripted_server(
            b"* OK IMAP4rev1\r\n",
            vec![
                b"* CAPABILITY IMAP4rev1 STARTTLS\r\n",
                b"a002 OK Begin TLS\r\n",
            ],
        )
        .await;

        assert_eq!(
            loopback_tester(port)
                .test_imap_injection_status()
                .await
                .unwrap(),
            StarttlsInjectionStatus::Inconclusive
        );
    }

    #[tokio::test]
    async fn test_refused_starttls_is_not_vulnerable() {
        for (greeting, responses, protocol) in [
            (
                &b"* OK IMAP4rev1\r\n"[..],
                vec![
                    &b"* CAPABILITY IMAP4rev1 STARTTLS\r\n"[..],
                    &b"a002 BAD no\r\n"[..],
                ],
                "imap",
            ),
            (
                &b"+OK POP3\r\n"[..],
                vec![&b"+OK CAPA\r\nSTLS\r\n.\r\n"[..], &b"-ERR no\r\n"[..]],
                "pop3",
            ),
        ] {
            let port = start_scripted_server(greeting, responses).await;
            let tester = loopback_tester(port);
            let status = if protocol == "imap" {
                tester.test_imap_injection_status().await
            } else {
                tester.test_pop3_injection_status().await
            }
            .unwrap();
            assert_eq!(status, StarttlsInjectionStatus::NotVulnerable, "{protocol}");
        }
    }

    #[tokio::test]
    async fn test_pop3_injection_vulnerable() {
        assert_pop3_injection(
            vec![b"+OK CAPA\r\nSTLS\r\n.\r\n", b"+OK STLS\r\n+OK USER\r\n"],
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn test_pop3_injection_vulnerable_when_stls_response_omits_stls_token() {
        assert_pop3_injection(
            vec![
                b"+OK CAPA\r\nSTLS\r\n.\r\n",
                b"+OK Begin TLS negotiation now\r\n+OK user accepted\r\n",
            ],
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn test_pop3_injection_vulnerable_when_user_response_omits_keyword() {
        assert_pop3_injection(
            vec![
                b"+OK CAPA\r\nSTLS\r\n.\r\n",
                b"+OK Begin TLS negotiation now\r\n+OK name is a valid mailbox\r\n",
            ],
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn test_pop3_injection_ignores_user_substrings() {
        assert_pop3_injection(
            vec![
                b"+OK CAPA\r\nSTLS\r\n.\r\n",
                b"+OK Begin TLS negotiation now\r\n-ERR superuser mode disabled\r\n",
            ],
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn test_pop3_stls_capability_is_case_insensitive() {
        assert_pop3_injection(
            vec![
                b"+OK CAPA\r\nstls\r\n.\r\n",
                b"+OK stls\r\n+OK user accepted\r\n",
            ],
            true,
        )
        .await;
    }

    #[tokio::test]
    async fn test_pop3_injection_is_inconclusive_without_greeting() {
        let port = start_scripted_server(b"", vec![]).await;

        assert_eq!(
            loopback_tester(port)
                .test_pop3_injection_status()
                .await
                .unwrap(),
            StarttlsInjectionStatus::Inconclusive
        );
    }

    #[tokio::test]
    async fn test_pop3_injection_rejects_non_ok_greeting() {
        let port = start_scripted_server(b"-ERR maintenance\r\n", vec![]).await;

        assert_eq!(
            loopback_tester(port)
                .test_pop3_injection_status()
                .await
                .unwrap(),
            StarttlsInjectionStatus::NotVulnerable
        );
    }

    #[tokio::test]
    async fn test_pop3_injection_is_inconclusive_without_capability_response() {
        let port = start_scripted_server(b"+OK POP3 server\r\n", vec![b""]).await;

        assert_eq!(
            loopback_tester(port)
                .test_pop3_injection_status()
                .await
                .unwrap(),
            StarttlsInjectionStatus::Inconclusive
        );
    }

    #[tokio::test]
    async fn test_pop3_injection_handles_truncated_capability_response() {
        let port =
            start_scripted_server(b"+OK POP3 server\r\n", vec![b"+OK CAPA\r\nSTLS\r\n"]).await;

        assert_eq!(
            loopback_tester(port)
                .test_pop3_injection_status()
                .await
                .unwrap(),
            StarttlsInjectionStatus::Inconclusive
        );
    }

    #[tokio::test]
    async fn test_pop3_injection_rejects_capability_without_stls() {
        let port =
            start_scripted_server(b"+OK POP3 server\r\n", vec![b"+OK CAPA\r\nTOP\r\n.\r\n"]).await;

        assert_eq!(
            loopback_tester(port)
                .test_pop3_injection_status()
                .await
                .unwrap(),
            StarttlsInjectionStatus::NotVulnerable
        );
    }

    #[tokio::test]
    async fn test_pop3_injection_is_inconclusive_without_stls_response() {
        let port = start_scripted_server(
            b"+OK POP3 server\r\n",
            vec![b"+OK CAPA\r\nSTLS\r\n.\r\n", b""],
        )
        .await;

        assert_eq!(
            loopback_tester(port)
                .test_pop3_injection_status()
                .await
                .unwrap(),
            StarttlsInjectionStatus::Inconclusive
        );
    }

    #[tokio::test]
    async fn test_pop3_injection_stls_accepted_then_closed_is_inconclusive() {
        let port = start_scripted_server(
            b"+OK POP3 server\r\n",
            vec![b"+OK CAPA\r\nSTLS\r\n.\r\n", b"+OK Begin TLS\r\n"],
        )
        .await;

        assert_eq!(
            loopback_tester(port)
                .test_pop3_injection_status()
                .await
                .unwrap(),
            StarttlsInjectionStatus::Inconclusive
        );
    }

    #[tokio::test]
    async fn test_non_starttls_port_details() {
        let tester = loopback_tester(9999);

        let result = tester
            .test_all()
            .await
            .expect("test assertion should succeed");
        assert!(!result.vulnerable);
        assert!(
            result
                .details
                .iter()
                .any(|d| d.contains("not a standard STARTTLS port"))
        );
    }

    #[tokio::test]
    async fn test_all_standard_protocols_report_missing_socket_addresses() {
        for (port, protocol) in [(25, "SMTP"), (143, "IMAP"), (110, "POP3")] {
            let tester = StarttlsInjectionTester::new(Target {
                hostname: "localhost".to_string(),
                port,
                ip_addresses: Vec::new(),
            });

            let result = tester.test_all().await.expect("test_all returns a result");
            assert!(!result.vulnerable);
            assert!(result.inconclusive);
            assert_eq!(result.details.len(), 1);
            assert!(result.details[0].contains(&format!("{protocol} test error")));
        }
    }

    #[tokio::test]
    async fn test_smtp_injection_inactive_target_is_inconclusive() {
        let tester = loopback_tester(inactive_loopback_port().await);

        let status = tester.test_smtp_injection_status().await.unwrap();
        assert_eq!(status, StarttlsInjectionStatus::Inconclusive);
    }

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

    /// Regression: a refused connection was dropped without a trace, so an
    /// inconclusive STARTTLS injection verdict could not be diagnosed.
    #[tokio::test]
    async fn test_connect_failure_is_logged_and_reported_inconclusive() {
        let logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer({
                let logs = std::sync::Arc::clone(&logs);
                move || LogBuffer(std::sync::Arc::clone(&logs))
            })
            .finish();
        let _guard = crate::test_tracing::set_subscriber(subscriber);

        let result = loopback_tester(inactive_loopback_port().await)
            .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP))
            .test_all()
            .await
            .unwrap();

        assert!(result.inconclusive && !result.vulnerable, "{result:?}");
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        assert!(
            logs.contains("vulnerability.starttls_injection.connect_failed"),
            "{logs}"
        );
        assert!(logs.contains("\"level\":\"WARN\""), "{logs}");
        assert!(logs.contains("\"error_code\":\""), "{logs}");
    }

    #[tokio::test]
    async fn test_imap_injection_inactive_target_is_inconclusive() {
        let tester = loopback_tester(inactive_loopback_port().await);

        let status = tester.test_imap_injection_status().await.unwrap();
        assert_eq!(status, StarttlsInjectionStatus::Inconclusive);
    }

    #[tokio::test]
    async fn test_pop3_injection_inactive_target_is_inconclusive() {
        let tester = loopback_tester(inactive_loopback_port().await);

        let status = tester.test_pop3_injection_status().await.unwrap();
        assert_eq!(status, StarttlsInjectionStatus::Inconclusive);
    }

    #[test]
    fn test_standard_port_not_vulnerable_detail_is_not_nonstandard() {
        let mut result = result_analysis::empty_result();

        result_analysis::record_probe_status(
            &mut result,
            StarttlsInjectionProtocol::Smtp,
            StarttlsInjectionStatus::NotVulnerable,
        );

        assert!(!result.vulnerable);
        assert!(!result.inconclusive);
        assert!(
            result
                .details
                .iter()
                .any(|detail| detail.contains("SMTP STARTTLS injection not detected"))
        );
        assert!(
            !result
                .details
                .iter()
                .any(|detail| detail.contains("not a standard STARTTLS port"))
        );
    }

    #[test]
    fn test_probe_result_records_each_status_and_errors() {
        let mut result = result_analysis::empty_result();
        for (protocol, status) in [
            (
                StarttlsInjectionProtocol::Smtp,
                StarttlsInjectionStatus::Vulnerable,
            ),
            (
                StarttlsInjectionProtocol::Imap,
                StarttlsInjectionStatus::NotVulnerable,
            ),
            (
                StarttlsInjectionProtocol::Pop3,
                StarttlsInjectionStatus::Inconclusive,
            ),
        ] {
            record_probe_result(&mut result, protocol, Ok(status));
        }
        record_probe_result(
            &mut result,
            StarttlsInjectionProtocol::Smtp,
            Err(crate::TlsError::NoSocketAddresses),
        );

        assert!(result.vulnerable);
        assert!(result.smtp_vulnerable);
        assert!(result.inconclusive);
        assert_eq!(result.details.len(), 4);
        assert!(result.details[0].contains("SMTP STARTTLS injection detected"));
        assert!(result.details[1].contains("IMAP STARTTLS injection not detected"));
        assert!(result.details[2].contains("POP3 STARTTLS injection test inconclusive"));
        assert!(result.details[3].contains("SMTP test error"));
    }

    #[tokio::test]
    async fn explicit_starttls_protocol_is_probed_on_a_nonstandard_port() {
        let port = start_scripted_server(
            b"220 smtp.example\r\n",
            vec![
                b"250-smtp.example\r\n250 STARTTLS\r\n",
                b"220 Ready to start TLS\r\n250 OK\r\n",
            ],
        )
        .await;
        let result = loopback_tester(port)
            .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP))
            .test_all()
            .await
            .expect("test_all returns a result");
        assert!(result.smtp_vulnerable, "{result:?}");

        for (protocol, name) in [
            (crate::starttls::StarttlsProtocol::IMAP, "IMAP"),
            (crate::starttls::StarttlsProtocol::POP3, "POP3"),
        ] {
            let result = StarttlsInjectionTester::new(Target {
                hostname: "localhost".to_string(),
                port: 2525,
                ip_addresses: Vec::new(),
            })
            .with_starttls(Some(protocol))
            .test_all()
            .await
            .expect("test_all returns a result");
            assert!(result.inconclusive);
            assert!(result.details[0].contains(&format!("{name} test error")));
        }

        // A STARTTLS protocol without an injection probe falls back to the port.
        let result = StarttlsInjectionTester::new(loopback_target(5222))
            .with_starttls(Some(crate::starttls::StarttlsProtocol::XMPP))
            .test_all()
            .await
            .expect("test_all returns a result");
        assert!(
            result
                .details
                .iter()
                .any(|d| d.contains("not a standard STARTTLS port"))
        );
    }
}
