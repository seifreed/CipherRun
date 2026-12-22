// Opossum: universal TLS desynchronization (2025), CVE-2025-49812.
//
// Opossum needs a server that speaks both implicit TLS (HTTPS on 443) and
// opportunistic TLS (an RFC 2817 `Upgrade: TLS/1.x` on cleartext HTTP, port
// 80). A man-in-the-middle redirects a client's implicit-TLS connection to the
// upgrade port, which desynchronizes request/response pairing. The detectable
// precondition is the upgrade itself: `curl -H "Upgrade: TLS/1.0" -i
// http://host/` answering `101 Switching Protocols`. This probe sends that
// request to the HTTP port of the same addresses the scan resolved.
//
// An earlier check under this name tried to infer CVE-2022-0778 (OpenSSL
// BN_mod_sqrt loop) from TLS handshake timing. That bug is not remotely
// testable without crashing the peer, and a completed handshake is no evidence
// either way, so that heuristic was removed.

use crate::Result;
use crate::constants::TLS_HANDSHAKE_TIMEOUT;
use crate::error::TlsError;
use crate::utils::network::Target;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Duration, timeout};

mod result;

pub use result::{OpossumStatus, OpossumTestResult};

/// Cleartext HTTP port paired with the scanned implicit-TLS port.
pub const OPOSSUM_HTTP_PORT: u16 = 80;
const RESPONSE_READ_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE_HEAD: usize = 8192;

/// Probe for the Opossum precondition (RFC 2817 TLS upgrade on cleartext HTTP).
pub struct OpossumTester {
    target: Target,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    /// Virtual host (`--sni-name`); `None` uses the target hostname.
    sni_hostname: Option<String>,
    test_all_ips: bool,
    http_port: u16,
}

impl OpossumTester {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            starttls: None,
            sni_hostname: None,
            test_all_ips: false,
            http_port: OPOSSUM_HTTP_PORT,
        }
    }

    /// A STARTTLS target is itself the opportunistic side; the HTTP pairing
    /// this probe checks does not apply to it.
    pub fn with_starttls(mut self, protocol: Option<crate::starttls::StarttlsProtocol>) -> Self {
        self.starttls = protocol;
        self
    }

    /// Send `sni` (from `--sni-name`) as the HTTP `Host` instead of the target hostname.
    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni_hostname = sni;
        self
    }

    pub fn with_test_all_ips(mut self, test_all_ips: bool) -> Self {
        self.test_all_ips = test_all_ips;
        self
    }

    /// Probe a cleartext HTTP port other than 80.
    pub fn with_http_port(mut self, port: u16) -> Self {
        self.http_port = port;
        self
    }

    /// RFC 7230 §5.4 `Host`: IPv6 literals in brackets (RFC 3986 IP-literal)
    /// and the port unless it is HTTP's default 80, as curl sends it.
    fn host_header(&self) -> String {
        let host = self
            .sni_hostname
            .as_deref()
            .unwrap_or(&self.target.hostname);
        if self.http_port == 80 {
            crate::utils::network::display_target_host(host)
        } else {
            crate::utils::network::canonical_target(host, self.http_port)
        }
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    pub async fn test(&self) -> Result<OpossumTestResult> {
        if let Some(protocol) = self.starttls {
            return Ok(OpossumTestResult::not_tested(&format!(
                "the scanned service upgrades via {protocol} STARTTLS; the probe pairs cleartext \
                 HTTP with an implicit-TLS port"
            )));
        }
        if self.target.port == self.http_port {
            return Ok(OpossumTestResult::not_tested(&format!(
                "the scanned port {} is the cleartext HTTP port itself",
                self.http_port
            )));
        }
        let addrs =
            crate::utils::target_addrs::socket_addrs_for_probe(&self.target, self.test_all_ips)?;
        let mut status = OpossumStatus::NotVulnerable;
        let mut evidence = Vec::with_capacity(addrs.len());
        for addr in addrs {
            let http_addr = SocketAddr::new(addr.ip(), self.http_port);
            let (addr_status, addr_evidence) = self.probe_addr(http_addr).await;
            tracing::debug!(event_name = "vulnerability.opossum.probe", addr = %http_addr, status = ?addr_status, "Opossum TLS-upgrade probe finished");
            status = status.merge(addr_status);
            evidence.push(format!("{}: {addr_evidence}", addr.ip()));
        }
        Ok(OpossumTestResult::from_probe(
            status,
            self.http_port,
            self.target.port,
            &evidence.join("; "),
        ))
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    async fn probe_addr(&self, addr: SocketAddr) -> (OpossumStatus, String) {
        self.probe_addr_with_timeout(addr, RESPONSE_READ_TIMEOUT)
            .await
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    async fn probe_addr_with_timeout(
        &self,
        addr: SocketAddr,
        read_timeout: Duration,
    ) -> (OpossumStatus, String) {
        let mut stream =
            match crate::utils::network::connect_with_timeout(addr, TLS_HANDSHAKE_TIMEOUT, None)
                .await
            {
                Ok(stream) => stream,
                Err(error) => return classify_connect_error(&error),
            };
        let request = upgrade_request(&self.host_header());
        match timeout(read_timeout, exchange(&mut stream, &request)).await {
            Ok(Ok(head)) => classify_upgrade_response(&head),
            Ok(Err(error)) => {
                tracing::debug!(event_name = "vulnerability.opossum.exchange_failed", error_kind = ?error.kind(), "Opossum upgrade exchange failed");
                (
                    OpossumStatus::Inconclusive,
                    format!("the upgrade exchange failed ({:?})", error.kind()),
                )
            }
            Err(_) => (
                OpossumStatus::Inconclusive,
                "no reply to the upgrade request before the timeout".to_string(),
            ),
        }
    }
}

/// The request `curl -H "Upgrade: TLS/1.0" -i http://host/` sends, plus the
/// `Connection: Upgrade` RFC 7230 requires for the hop-by-hop header.
fn upgrade_request(host: &str) -> String {
    format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: CipherRun\r\nUpgrade: TLS/1.0\r\n\
         Connection: Upgrade\r\nAccept: */*\r\n\r\n"
    )
}

/// A refused connection is evidence there is no cleartext HTTP service to
/// upgrade; any other failure (timeout, filtered, proxy error) proves nothing.
fn classify_connect_error(error: &TlsError) -> (OpossumStatus, String) {
    match error {
        TlsError::ConnectionRefused { .. } => (
            OpossumStatus::NotVulnerable,
            "connection refused (no cleartext HTTP service)".to_string(),
        ),
        other => (
            OpossumStatus::Inconclusive,
            format!("could not connect ({})", other.observability_code()),
        ),
    }
}

/// Send the upgrade request, then read until the end of the response head,
/// EOF, or `MAX_RESPONSE_HEAD` bytes.
async fn exchange(stream: &mut tokio::net::TcpStream, request: &str) -> std::io::Result<Vec<u8>> {
    stream.write_all(request.as_bytes()).await?;
    let mut head = Vec::new();
    let mut chunk = [0u8; 1024];
    while head.len() < MAX_RESPONSE_HEAD && !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        head.extend_from_slice(&chunk[..read]);
    }
    Ok(head)
}

/// `101 Switching Protocols` (or `426 Upgrade Required`) naming a `TLS/x`
/// protocol in its `Upgrade` header means the port does the RFC 2817 upgrade.
/// Any other HTTP reply means the header was refused or ignored.
fn classify_upgrade_response(head: &[u8]) -> (OpossumStatus, String) {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    if !status_line.starts_with("HTTP/") {
        return (
            OpossumStatus::Inconclusive,
            "the reply was not HTTP".to_string(),
        );
    }
    let code = status_line.split_whitespace().nth(1).unwrap_or_default();
    let upgrade = lines
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("upgrade"))
        .map(|(_, value)| value.trim().to_string());
    let offers_tls = upgrade.as_deref().is_some_and(|value| {
        value
            .split(',')
            .any(|token| token.trim().to_ascii_uppercase().starts_with("TLS/"))
    });
    let shown = printable(status_line);
    if matches!(code, "101" | "426") && offers_tls {
        let shown_upgrade = printable(upgrade.as_deref().unwrap_or_default());
        (
            OpossumStatus::Vulnerable,
            format!("answered `{shown}` with `Upgrade: {shown_upgrade}`"),
        )
    } else {
        (
            OpossumStatus::NotVulnerable,
            format!("answered `{shown}` without switching to TLS"),
        )
    }
}

/// Bound and strip control characters from peer-supplied text before it
/// reaches reports and logs.
fn printable(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(120).collect()
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::vulnerabilities::test_support::two_ip_example_target;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Fake HTTP server: answers every connection with `reply` after reading
    /// the request head, and hands back the first request it saw.
    async fn spawn_http_server(
        reply: &'static [u8],
        connections: usize,
    ) -> (u16, tokio::task::JoinHandle<Vec<u8>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            let mut first = Vec::new();
            for index in 0..connections {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut buf = [0u8; 512];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    request.extend_from_slice(&buf[..n]);
                }
                stream.write_all(reply).await.unwrap();
                if index == 0 {
                    first = request;
                }
            }
            first
        });
        (port, handle)
    }

    fn local_target(port: u16) -> Target {
        Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .unwrap()
    }

    /// Regression: an IPv6-literal target produced `Host: 2001:db8::1`, which
    /// is not a valid RFC 7230 Host, and a non-default HTTP port was dropped.
    #[test]
    fn host_header_brackets_ipv6_literals_and_keeps_non_default_ports() {
        let ipv6 = Target::with_ips(
            "2001:db8::1".to_string(),
            443,
            vec!["2001:db8::1".parse().unwrap()],
        )
        .unwrap();
        let cases = [
            (OpossumTester::new(ipv6.clone()), "[2001:db8::1]"),
            (
                OpossumTester::new(ipv6).with_http_port(8080),
                "[2001:db8::1]:8080",
            ),
            (OpossumTester::new(local_target(443)), "localhost"),
            (
                OpossumTester::new(local_target(443)).with_http_port(8080),
                "localhost:8080",
            ),
        ];
        for (tester, expected) in cases {
            assert_eq!(tester.host_header(), expected);
        }
    }

    #[tokio::test]
    async fn server_accepting_the_upgrade_is_vulnerable() {
        let (port, server) = spawn_http_server(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: TLS/1.0, HTTP/1.1\r\nConnection: Upgrade\r\n\r\n",
            1,
        )
        .await;
        let result = OpossumTester::new(local_target(443))
            .with_http_port(port)
            .with_sni(Some("vhost.example".to_string()))
            .test()
            .await
            .unwrap();
        assert!(result.vulnerable, "{}", result.details);
        assert_eq!(result.status, OpossumStatus::Vulnerable);
        assert!(result.details.contains("101 Switching Protocols"));
        let request = String::from_utf8(server.await.unwrap()).unwrap();
        assert!(request.starts_with("GET / HTTP/1.1\r\n"));
        assert!(request.contains(&format!("\r\nHost: vhost.example:{port}\r\n")));
        assert!(request.contains("\r\nUpgrade: TLS/1.0\r\n"));
    }

    #[tokio::test]
    async fn server_ignoring_the_upgrade_is_not_vulnerable_with_evidence() {
        let (port, server) = spawn_http_server(
            b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://localhost/\r\n\r\n",
            1,
        )
        .await;
        let result = OpossumTester::new(local_target(443))
            .with_http_port(port)
            .test()
            .await
            .unwrap();
        assert!(
            !result.vulnerable && !result.inconclusive,
            "{}",
            result.details
        );
        assert!(result.details.contains("301 Moved Permanently"));
        let request = String::from_utf8(server.await.unwrap()).unwrap();
        assert!(request.contains(&format!("\r\nHost: localhost:{port}\r\n")));
    }

    #[tokio::test]
    async fn refused_http_port_is_not_vulnerable_and_silent_port_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed = listener.local_addr().unwrap().port();
        drop(listener);
        let refused = OpossumTester::new(local_target(443))
            .with_http_port(closed)
            .test()
            .await
            .unwrap();
        assert!(!refused.vulnerable && !refused.inconclusive);
        assert!(refused.details.contains("connection refused"));

        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = silent.local_addr().unwrap();
        let hold = tokio::spawn(async move { silent.accept().await.map(|(s, _)| s) });
        let (status, evidence) = OpossumTester::new(local_target(443))
            .probe_addr_with_timeout(addr, Duration::from_millis(50))
            .await;
        assert_eq!(status, OpossumStatus::Inconclusive);
        assert!(evidence.contains("timeout"));
        drop(hold);
    }

    #[tokio::test]
    async fn peer_closing_without_reply_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            drop(stream);
        });
        let (status, evidence) = OpossumTester::new(local_target(443)).probe_addr(addr).await;
        server.await.unwrap();
        assert_eq!(status, OpossumStatus::Inconclusive, "{evidence}");
    }

    #[tokio::test]
    async fn reply_cut_short_by_eof_is_classified_from_what_arrived() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buf = [0u8; 512];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut buf).await.unwrap();
                assert!(n > 0, "the request ended early");
                request.extend_from_slice(&buf[..n]);
            }
            // A status line, then EOF before the end of the head.
            stream.write_all(b"HTTP/1.1 200 OK\r\n").await.unwrap();
            stream.shutdown().await.unwrap();
            stream
        });
        let (status, evidence) = OpossumTester::new(local_target(443)).probe_addr(addr).await;
        drop(server.await.unwrap());
        assert_eq!(status, OpossumStatus::NotVulnerable, "{evidence}");
        assert!(evidence.contains("200 OK"), "{evidence}");
    }

    #[tokio::test]
    async fn peer_resetting_after_the_request_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            assert!(stream.read(&mut buf).await.unwrap() > 0);
            stream.set_zero_linger().unwrap();
            drop(stream);
        });
        let (status, evidence) = OpossumTester::new(local_target(443)).probe_addr(addr).await;
        server.await.unwrap();
        assert_eq!(status, OpossumStatus::Inconclusive);
        assert!(evidence.contains("exchange failed"), "{evidence}");
    }

    #[tokio::test]
    async fn starttls_and_same_port_targets_are_not_tested() {
        let starttls = OpossumTester::new(local_target(25))
            .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP))
            .test()
            .await
            .unwrap();
        assert!(starttls.inconclusive && !starttls.vulnerable);
        assert!(starttls.details.contains("not tested"));

        let same_port = OpossumTester::new(local_target(80)).test().await.unwrap();
        assert!(same_port.inconclusive && same_port.details.contains("port 80"));
    }

    #[test]
    fn probe_addrs_honour_all_ips() {
        let tester = OpossumTester::new(two_ip_example_target(443)).with_test_all_ips(true);
        assert!(tester.test_all_ips);
        assert_eq!(tester.http_port, OPOSSUM_HTTP_PORT);
    }

    #[test]
    fn response_classification_covers_upgrade_variants() {
        let cases: [(&[u8], OpossumStatus); 7] = [
            (
                b"HTTP/1.1 101 Switching Protocols\r\nupgrade: tls/1.2\r\n\r\n",
                OpossumStatus::Vulnerable,
            ),
            (
                b"HTTP/1.1 426 Upgrade Required\r\nUpgrade: TLS/1.0, HTTP/1.1\r\n\r\n",
                OpossumStatus::Vulnerable,
            ),
            (
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n",
                OpossumStatus::NotVulnerable,
            ),
            (
                b"HTTP/1.1 200 OK\r\nUpgrade: TLS/1.0\r\n\r\n",
                OpossumStatus::NotVulnerable,
            ),
            (
                b"HTTP/1.1 400 Bad Request\r\n\r\nUpgrade: TLS/1.0\r\n",
                OpossumStatus::NotVulnerable,
            ),
            (b"SSH-2.0-OpenSSH_9.6\r\n", OpossumStatus::Inconclusive),
            (b"", OpossumStatus::Inconclusive),
        ];
        for (head, expected) in cases {
            assert_eq!(
                classify_upgrade_response(head).0,
                expected,
                "{}",
                String::from_utf8_lossy(head)
            );
        }
        let (_, evidence) = classify_upgrade_response(b"HTTP/1.1 200 \x1b[31mOK\r\n\r\n");
        assert!(!evidence.contains('\x1b'));
    }

    #[test]
    fn connect_errors_other_than_refusal_are_inconclusive() {
        let (status, evidence) = classify_connect_error(&TlsError::ConnectionTimeout {
            duration: Duration::from_secs(1),
            addr: "127.0.0.1:80".parse().unwrap(),
        });
        assert_eq!(status, OpossumStatus::Inconclusive);
        assert!(evidence.contains("could not connect"));
    }
}
