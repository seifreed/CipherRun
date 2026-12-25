// Automatic Protocol Detection
// Detects HTTP, SMTP, IMAP, POP3, FTP, XMPP, LDAP, etc. automatically

mod heuristics;
mod model;

pub use model::{ApplicationProtocol, DetectedProtocol};

use crate::Result;
use heuristics::{analyze_banner, extract_version, protocol_from_port, requires_starttls};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};

/// Protocol detector
pub struct ProtocolDetector;

const MAX_HTTP_STATUS_LINE_LEN: usize = 8192;

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
fn protocol_read_timeout() -> Duration {
    Duration::from_millis(500)
}

#[cfg(not(test))]
fn protocol_read_timeout() -> Duration {
    Duration::from_secs(3)
}

fn should_probe_http(port: u16) -> bool {
    matches!(port, 80 | 8000 | 8080)
}

impl ProtocolDetector {
    /// Detect protocol automatically
    pub async fn detect(host: &str, port: u16) -> Result<DetectedProtocol> {
        Self::detect_with_port_hint(
            host,
            port,
            protocol_from_port(port),
            should_probe_http(port),
        )
        .await
    }

    async fn detect_with_port_hint(
        host: &str,
        port: u16,
        port_hint: ApplicationProtocol,
        http_port_hint: bool,
    ) -> Result<DetectedProtocol> {
        let detected = match Self::detect_by_banner_with_http_hint(host, port, http_port_hint).await
        {
            Ok(detected) => detected,
            Err(crate::TlsError::ConnectionClosed { .. }) if http_port_hint => DetectedProtocol {
                protocol: ApplicationProtocol::Unknown,
                version: None,
                banner: None,
                requires_starttls: false,
                confidence: 0.0,
            },
            Err(error) => return Err(error),
        };

        let protocol = if detected.protocol != ApplicationProtocol::Unknown {
            detected.protocol
        } else {
            port_hint
        };

        Ok(DetectedProtocol {
            protocol,
            version: detected.version,
            banner: detected.banner,
            requires_starttls: requires_starttls(protocol),
            confidence: detected.confidence,
        })
    }

    /// Detect protocol by connecting and reading banner; `http_port_hint`
    /// sends an HTTP request when the banner is empty or unknown.
    async fn detect_by_banner_with_http_hint(
        host: &str,
        port: u16,
        http_port_hint: bool,
    ) -> Result<DetectedProtocol> {
        let connect_timeout = Duration::from_secs(5);
        let read_timeout = protocol_read_timeout();

        let mut stream = timeout(connect_timeout, TcpStream::connect((host, port)))
            .await
            .map_err(|_| crate::TlsError::Other("Connection timeout".to_string()))??;

        let mut banner = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            match timeout(read_timeout, stream.read(&mut chunk)).await {
                Ok(Ok(0)) if http_port_hint && banner.is_empty() => {
                    return Self::detect_http(&mut stream).await;
                }
                Ok(Ok(0)) if banner.is_empty() => {
                    return Ok(DetectedProtocol {
                        protocol: ApplicationProtocol::Unknown,
                        version: None,
                        banner: None,
                        requires_starttls: false,
                        confidence: 0.0,
                    });
                }
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    banner.extend_from_slice(&chunk[..n]);
                    let (protocol, _) = analyze_banner(&banner);
                    if matches!(
                        protocol,
                        ApplicationProtocol::Mysql | ApplicationProtocol::MongoDB
                    ) || banner.contains(&b'\n')
                        || banner.len() >= 1024
                    {
                        break;
                    }
                }
                Ok(Err(error)) => return Err(error.into()),
                Err(_) if !banner.is_empty() => break,
                Err(_) if http_port_hint => {
                    return Self::detect_http(&mut stream).await;
                }
                Err(_) => {
                    return Err(crate::TlsError::Timeout {
                        duration: Some(read_timeout),
                    });
                }
            }
        }

        let banner_bytes = banner.as_slice();
        let (protocol, confidence) = analyze_banner(banner_bytes);

        if protocol == ApplicationProtocol::Unknown && http_port_hint {
            return Self::detect_http(&mut stream).await;
        }

        Ok(DetectedProtocol {
            protocol,
            version: extract_version(banner_bytes, protocol)?,
            // Empty banners return above, so this path always has bytes.
            banner: Some(String::from_utf8_lossy(banner_bytes).to_string()),
            requires_starttls: requires_starttls(protocol),
            confidence,
        })
    }

    /// Detect HTTP specifically
    async fn detect_http(stream: &mut TcpStream) -> Result<DetectedProtocol> {
        let request = b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n";
        stream.write_all(request).await?;

        let read_timeout = protocol_read_timeout();
        let mut reader = BufReader::new(stream);
        let mut response_str = String::new();
        timeout(
            read_timeout,
            Self::read_http_status_line(&mut reader, &mut response_str),
        )
        .await
        .map_err(|_| crate::TlsError::Timeout {
            duration: Some(read_timeout),
        })??;

        if response_str.starts_with("HTTP/") {
            let version = response_str
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().next())
                .map(|value| value.to_string());

            Ok(DetectedProtocol {
                protocol: ApplicationProtocol::Http,
                version,
                banner: Some(response_str),
                requires_starttls: false,
                confidence: 0.99,
            })
        } else {
            Ok(DetectedProtocol {
                protocol: ApplicationProtocol::Unknown,
                version: None,
                banner: None,
                requires_starttls: false,
                confidence: 0.0,
            })
        }
    }

    async fn read_http_status_line<R>(reader: &mut R, line: &mut String) -> Result<usize>
    where
        R: AsyncBufRead + Unpin,
    {
        let mut bytes = Vec::new();

        loop {
            let (consume, done) = {
                let available = reader.fill_buf().await?;
                if available.is_empty() {
                    return if bytes.is_empty() {
                        Err(crate::TlsError::ConnectionClosed {
                            details: "Connection closed while reading HTTP status line".to_string(),
                        })
                    } else {
                        Err(crate::TlsError::ParseError {
                            message: "HTTP status line ended without newline".to_string(),
                        })
                    };
                }

                let newline = available.iter().position(|&byte| byte == b'\n');
                let consume = newline.map_or(available.len(), |index| index + 1);
                if bytes.len().saturating_add(consume) > MAX_HTTP_STATUS_LINE_LEN {
                    return Err(crate::TlsError::UnexpectedResponse {
                        details: "HTTP status line too long".to_string(),
                    });
                }

                bytes.extend_from_slice(&available[..consume]);
                (consume, newline.is_some())
            };

            reader.consume(consume);
            if done {
                break;
            }
        }

        let text = String::from_utf8(bytes).map_err(|error| crate::TlsError::ParseError {
            message: format!("HTTP status line is not valid UTF-8: {error}"),
        })?;
        let len = text.len();
        line.push_str(&text);
        Ok(len)
    }

    /// Get STARTTLS command for protocol
    pub fn starttls_command(protocol: ApplicationProtocol) -> Option<&'static str> {
        match protocol {
            ApplicationProtocol::SmtpStartTls => Some("STARTTLS\r\n"),
            ApplicationProtocol::ImapStartTls => Some("a002 STARTTLS\r\n"),
            ApplicationProtocol::Pop3StartTls => Some("STLS\r\n"),
            ApplicationProtocol::FtpStartTls => Some("AUTH TLS\r\n"),
            ApplicationProtocol::XmppStartTls => {
                Some("<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
            }
            ApplicationProtocol::LdapStartTls => None,
            _ => None,
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::auto_detection::heuristics::{
        analyze_banner, protocol_from_port, requires_starttls,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[test]
    fn test_protocol_from_port() {
        assert_eq!(protocol_from_port(443), ApplicationProtocol::Https);
        assert_eq!(protocol_from_port(25), ApplicationProtocol::SmtpStartTls);
        assert_eq!(protocol_from_port(2525), ApplicationProtocol::SmtpStartTls);
        assert_eq!(protocol_from_port(143), ApplicationProtocol::ImapStartTls);
        assert_eq!(protocol_from_port(110), ApplicationProtocol::Pop3StartTls);
        assert_eq!(protocol_from_port(21), ApplicationProtocol::FtpStartTls);
        assert_eq!(protocol_from_port(5269), ApplicationProtocol::XmppStartTls);
    }

    #[test]
    fn test_http_probe_ports_match_http_port_hints() {
        assert!(should_probe_http(80));
        assert!(should_probe_http(8000));
        assert!(should_probe_http(8080));
        assert!(!should_probe_http(443));
        assert!(!should_probe_http(8443));
    }

    #[test]
    fn test_analyze_smtp_banner() {
        let banner = "220 mail.example.com ESMTP Postfix";
        let (protocol, confidence) = analyze_banner(banner.as_bytes());
        assert_eq!(protocol, ApplicationProtocol::SmtpStartTls);
        assert!(confidence > 0.9);
    }

    #[test]
    fn test_analyze_pop3_banner() {
        let banner = "+OK POP3 server ready";
        let (protocol, confidence) = analyze_banner(banner.as_bytes());
        assert_eq!(protocol, ApplicationProtocol::Pop3StartTls);
        assert!(confidence > 0.9);
    }

    #[test]
    fn test_analyze_pop3_banner_without_pop_keyword() {
        let banner = "+OK Dovecot ready";
        let (protocol, confidence) = analyze_banner(banner.as_bytes());
        assert_eq!(protocol, ApplicationProtocol::Pop3StartTls);
        assert!(confidence > 0.9);
    }

    #[test]
    fn test_analyze_pop3_rejects_generic_ok_banner() {
        let banner = "+OK service ready";
        let (protocol, _confidence) = analyze_banner(banner.as_bytes());
        assert_eq!(protocol, ApplicationProtocol::Unknown);
    }

    #[test]
    fn test_analyze_imap_banner() {
        let banner = "* OK IMAP4rev1 Server ready";
        let (protocol, confidence) = analyze_banner(banner.as_bytes());
        assert_eq!(protocol, ApplicationProtocol::ImapStartTls);
        assert!(confidence > 0.9);
    }

    #[test]
    fn test_analyze_imap_requires_greeting_at_start() {
        let banner = "NOTICE: literal * OK text before imap docs";
        let (protocol, _confidence) = analyze_banner(banner.as_bytes());
        assert_eq!(protocol, ApplicationProtocol::Unknown);
    }

    #[test]
    fn test_analyze_banner_unknown() {
        let banner = "Welcome to custom service";
        let (protocol, confidence) = analyze_banner(banner.as_bytes());
        assert_eq!(protocol, ApplicationProtocol::Unknown);
        assert!(confidence < 0.5);
    }

    #[test]
    fn test_analyze_mysql_rejects_truncated_declared_packet() {
        let banner = b"\x09\x00\x00\x00\x0a8.0.31\x00";
        let (protocol, confidence) = analyze_banner(banner);
        assert_eq!(protocol, ApplicationProtocol::Unknown);
        assert_eq!(confidence, 0.0);
    }

    #[test]
    fn test_analyze_postgres_requires_greeting_at_start() {
        let banner = "NOTICE: PostgreSQL docs are available";
        let (protocol, _confidence) = analyze_banner(banner.as_bytes());
        assert_eq!(protocol, ApplicationProtocol::Unknown);
    }

    #[test]
    fn test_requires_starttls() {
        assert!(requires_starttls(ApplicationProtocol::SmtpStartTls));
        assert!(requires_starttls(ApplicationProtocol::ImapStartTls));
        assert!(requires_starttls(ApplicationProtocol::Mysql));
        assert!(requires_starttls(ApplicationProtocol::Postgres));
        assert!(!requires_starttls(ApplicationProtocol::Https));
    }

    #[test]
    fn test_starttls_command() {
        assert_eq!(
            ProtocolDetector::starttls_command(ApplicationProtocol::SmtpStartTls),
            Some("STARTTLS\r\n")
        );
        assert_eq!(
            ProtocolDetector::starttls_command(ApplicationProtocol::ImapStartTls),
            Some("a002 STARTTLS\r\n")
        );
        assert_eq!(
            ProtocolDetector::starttls_command(ApplicationProtocol::Pop3StartTls),
            Some("STLS\r\n")
        );
    }

    #[test]
    fn test_starttls_command_covers_remaining_protocols() {
        assert_eq!(
            ProtocolDetector::starttls_command(ApplicationProtocol::FtpStartTls),
            Some("AUTH TLS\r\n")
        );
        assert_eq!(
            ProtocolDetector::starttls_command(ApplicationProtocol::XmppStartTls),
            Some("<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
        );
        assert_eq!(
            ProtocolDetector::starttls_command(ApplicationProtocol::LdapStartTls),
            None
        );
        assert_eq!(
            ProtocolDetector::starttls_command(ApplicationProtocol::Https),
            None
        );
    }

    async fn spawn_banner_server(banner: &'static [u8]) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let _ = stream.write_all(banner).await;
            }
        });

        port
    }

    async fn spawn_http_server() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 256];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });

        port
    }

    async fn spawn_stalling_server(read_request: bool) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                if read_request {
                    let mut buf = [0u8; 256];
                    let _ = stream.read(&mut buf).await;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });

        port
    }

    async fn spawn_mysql_banner_without_newline() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let banner = b"\x08\x00\x00\x00\x0a8.0.31\x00";
                let _ = stream.write_all(banner).await;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });

        port
    }

    #[tokio::test]
    async fn test_detect_public_api_returns_starttls_requirements_for_banner() {
        let port = spawn_banner_server(b"220 mail.example.com ESMTP Postfix\r\n").await;
        let detected = ProtocolDetector::detect("127.0.0.1", port)
            .await
            .expect("test assertion should succeed");

        assert_eq!(detected.protocol, ApplicationProtocol::SmtpStartTls);
        assert!(detected.requires_starttls);
        assert!(detected.banner.is_some());
    }

    #[tokio::test]
    async fn test_detect_by_banner_accepts_invalid_utf8_text_banner() {
        let port = spawn_banner_server(b"220 mail.example.com ESMTP Postfix\xff\r\n").await;
        let detected = ProtocolDetector::detect_by_banner_with_http_hint("127.0.0.1", port, false)
            .await
            .expect("invalid UTF-8 in a text banner should not abort detection");

        assert_eq!(detected.protocol, ApplicationProtocol::SmtpStartTls);
        assert_eq!(
            detected.version.as_deref(),
            Some("220 mail.example.com ESMTP Postfix\u{fffd}")
        );
    }

    #[tokio::test]
    async fn test_detect_http_response() {
        let port = spawn_http_server().await;
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("test assertion should succeed");
        let detected = ProtocolDetector::detect_http(&mut stream)
            .await
            .expect("test assertion should succeed");

        assert_eq!(detected.protocol, ApplicationProtocol::Http);
        assert!(
            detected
                .version
                .as_deref()
                .unwrap_or("")
                .starts_with("HTTP/")
        );
    }

    #[tokio::test]
    async fn test_detect_by_banner_probes_http_after_empty_timeout_with_port_hint() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 128];
            let read = stream.read(&mut request).await.unwrap();
            assert!(request[..read].starts_with(b"GET / HTTP/1.0"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });

        let detected = ProtocolDetector::detect_by_banner_with_http_hint("127.0.0.1", port, true)
            .await
            .expect("an HTTP hint should trigger a request after banner timeout");
        server.await.unwrap();

        assert_eq!(detected.protocol, ApplicationProtocol::Http);
        assert_eq!(detected.version.as_deref(), Some("HTTP/1.1"));
    }

    #[tokio::test]
    async fn test_detect_http_fragmented_status_line() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 256];
                let _ = stream.read(&mut buf).await;
                stream.write_all(b"HTTP/1.1 200").await.unwrap();
                stream.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
                stream
                    .write_all(b" OK\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            }
        });

        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("test assertion should succeed");
        let detected = ProtocolDetector::detect_http(&mut stream)
            .await
            .expect("test assertion should succeed");

        assert_eq!(detected.protocol, ApplicationProtocol::Http);
        assert!(
            detected
                .version
                .as_deref()
                .unwrap_or("")
                .starts_with("HTTP/")
        );
    }

    #[tokio::test]
    async fn test_detect_http_rejects_oversized_status_line() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 256];
                let _ = stream.read(&mut buf).await;
                let line = vec![b'A'; MAX_HTTP_STATUS_LINE_LEN + 1];
                let _ = stream.write_all(&line).await;
            }
        });

        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("test assertion should succeed");
        let err = ProtocolDetector::detect_http(&mut stream)
            .await
            .expect_err("oversized status line should fail");

        assert!(err.to_string().contains("HTTP status line too long"));
    }

    #[tokio::test]
    async fn test_detect_http_rejects_partial_status_line_without_newline() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 256];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(b"HTTP/1.1 200 OK").await;
            }
        });

        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("test assertion should succeed");
        let err = ProtocolDetector::detect_http(&mut stream)
            .await
            .expect_err("partial status line should fail");

        assert!(err.to_string().contains("without newline"));
    }

    #[tokio::test]
    async fn test_detect_http_rejects_closed_connection_without_status_line() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 256];
                let _ = stream.read(&mut buf).await;
                drop(stream);
            }
        });

        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("test assertion should succeed");
        let err = ProtocolDetector::detect_http(&mut stream)
            .await
            .expect_err("closed connection should fail");

        assert!(err.to_string().contains("Connection closed"));
    }

    #[tokio::test]
    async fn test_detect_http_rejects_invalid_utf8_status_line() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut request = [0u8; 256];
                let _ = stream.read(&mut request).await;
                let _ = stream.write_all(&[0xff, b'\n']).await;
            }
        });

        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let error = ProtocolDetector::detect_http(&mut stream)
            .await
            .expect_err("invalid UTF-8 status line should fail parsing");

        assert!(error.to_string().contains("not valid UTF-8"));
    }

    #[tokio::test]
    async fn test_detect_falls_back_to_http_after_empty_banner_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                stream
                    .shutdown()
                    .await
                    .expect("server should close its write half");
                let mut request = [0u8; 256];
                let bytes = stream
                    .read(&mut request)
                    .await
                    .expect("HTTP fallback request should be read");
                assert!(request[..bytes].starts_with(b"GET / HTTP/1.0"));
            }
        });

        // An ephemeral port stands in for an HTTP port (80/8000/8080), whose
        // hints `detect` derives with `protocol_from_port`/`should_probe_http`.
        let detection = ProtocolDetector::detect_with_port_hint(
            "127.0.0.1",
            port,
            ApplicationProtocol::Http,
            true,
        )
        .await;
        server
            .await
            .expect("loopback fixture should receive the HTTP fallback request");
        let detected = detection.expect("HTTP port hint should be returned after empty banner EOF");

        assert_eq!(detected.protocol, ApplicationProtocol::Http);
        assert_eq!(detected.version, None);
        assert!(detected.banner.is_none());
    }

    #[tokio::test]
    async fn test_detect_by_banner_fragmented_smtp_banner() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                stream.write_all(b"220 mail.example.com").await.unwrap();
                stream.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
                stream.write_all(b" ESMTP Postfix\r\n").await.unwrap();
            }
        });

        let detected = ProtocolDetector::detect_by_banner_with_http_hint("127.0.0.1", port, false)
            .await
            .expect("test assertion should succeed");

        assert_eq!(detected.protocol, ApplicationProtocol::SmtpStartTls);
        assert!(detected.banner.as_deref().unwrap_or("").contains("Postfix"));
    }

    #[tokio::test]
    async fn test_detect_by_banner_uses_partial_banner_on_timeout() {
        let port = spawn_mysql_banner_without_newline().await;

        let detected = ProtocolDetector::detect_by_banner_with_http_hint("127.0.0.1", port, false)
            .await
            .expect("partial banner should be analyzed after read timeout");

        assert_eq!(detected.protocol, ApplicationProtocol::Mysql);
        assert!(detected.banner.is_some());
    }

    #[tokio::test]
    async fn test_detect_uses_http_port_hint_when_probe_response_is_unknown() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                stream.write_all(b"not an HTTP response\r\n").await.unwrap();
            }
        });

        let detected = ProtocolDetector::detect_with_port_hint(
            "127.0.0.1",
            port,
            ApplicationProtocol::Http,
            false,
        )
        .await
        .expect("test assertion should succeed");

        assert_eq!(detected.protocol, ApplicationProtocol::Http);
        assert_eq!(detected.version, None);
        assert_eq!(detected.banner.as_deref(), Some("not an HTTP response\r\n"));
        assert!(!detected.requires_starttls);
        assert_eq!(detected.confidence, 0.0);
    }

    #[tokio::test]
    async fn test_detect_http_returns_unknown_for_non_http_status_line() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"BAD response\r\n").await.unwrap();
            crate::utils::test_support::finish_reply(&mut stream).await;
        });
        let mut stream = TcpStream::connect(addr).await.unwrap();

        let detected = ProtocolDetector::detect_http(&mut stream)
            .await
            .expect("an invalid HTTP status line should be classified as unknown");

        drop(stream);
        server.await.unwrap();
        assert_eq!(detected.protocol, ApplicationProtocol::Unknown);
        assert_eq!(detected.version, None);
        assert_eq!(detected.banner, None);
        assert_eq!(detected.confidence, 0.0);
    }

    #[tokio::test]
    async fn test_detect_propagates_connection_failures() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let error = ProtocolDetector::detect("127.0.0.1", port)
            .await
            .expect_err("a refused connection must not be classified");

        assert!(!matches!(error, crate::TlsError::ConnectionClosed { .. }));
    }

    #[tokio::test(start_paused = true)]
    async fn test_detect_by_banner_times_out_when_listener_backlog_is_full() {
        use socket2::{Domain, Socket, Type};

        // A listener that never accepts stops completing handshakes once its
        // backlog is full, so the next connect hangs until the connect timeout.
        let listener = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        listener
            .bind(&std::net::SocketAddr::from(([127, 0, 0, 1], 0)).into())
            .unwrap();
        listener.listen(1).unwrap();
        let addr = listener.local_addr().unwrap().as_socket().unwrap();

        let mut queued = Vec::new();
        let backlog_full = loop {
            match std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
                Ok(stream) => queued.push(stream),
                Err(_) => break true,
            }
            if queued.len() >= 1024 {
                break false;
            }
        };
        assert!(backlog_full, "listener backlog should fill up");

        let error =
            ProtocolDetector::detect_by_banner_with_http_hint("127.0.0.1", addr.port(), false)
                .await
                .expect_err("a connect that never completes must time out");

        assert!(error.to_string().contains("Connection timeout"));
        drop(queued);
    }

    #[tokio::test]
    async fn test_detect_by_banner_returns_unknown_when_non_http_peer_closes_silently() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            drop(stream);
        });

        let detected = ProtocolDetector::detect_by_banner_with_http_hint("127.0.0.1", port, false)
            .await
            .expect("an empty banner is an unknown protocol, not an error");
        server.await.unwrap();

        assert_eq!(detected.protocol, ApplicationProtocol::Unknown);
        assert!(detected.banner.is_none());
        assert_eq!(detected.confidence, 0.0);
    }

    #[tokio::test]
    async fn test_detect_by_banner_analyzes_partial_banner_after_peer_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream
                .write_all(b"220 mail.example.com ESMTP")
                .await
                .unwrap();
        });

        let detected = ProtocolDetector::detect_by_banner_with_http_hint("127.0.0.1", port, false)
            .await
            .expect("a banner cut short by peer close should still be analyzed");
        server.await.unwrap();

        assert_eq!(
            detected.banner.as_deref(),
            Some("220 mail.example.com ESMTP")
        );
    }

    #[tokio::test]
    async fn test_detect_by_banner_propagates_connection_reset() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            stream.set_zero_linger().unwrap();
            drop(stream);
        });

        let error = ProtocolDetector::detect_by_banner_with_http_hint("127.0.0.1", port, false)
            .await
            .expect_err("an aborted connection must surface as an error");
        server.await.unwrap();

        assert!(!matches!(error, crate::TlsError::Timeout { .. }));
    }

    #[tokio::test]
    async fn test_detect_by_banner_probes_http_when_banner_is_unknown_with_port_hint() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream
                .write_all(b"unrecognized greeting\r\n")
                .await
                .unwrap();
            let mut request = [0; 128];
            let read = stream.read(&mut request).await.unwrap();
            assert!(request[..read].starts_with(b"GET / HTTP/1.0"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });

        let detected = ProtocolDetector::detect_by_banner_with_http_hint("127.0.0.1", port, true)
            .await
            .expect("an unknown banner with an HTTP hint should trigger an HTTP probe");
        server.await.unwrap();

        assert_eq!(detected.protocol, ApplicationProtocol::Http);
        assert_eq!(detected.version.as_deref(), Some("HTTP/1.1"));
    }

    #[tokio::test]
    async fn test_detect_with_http_port_hint_probes_http_after_unknown_banner() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream
                .write_all(b"custom unknown service\r\n")
                .await
                .unwrap();
            let mut request = [0u8; 256];
            let bytes = stream.read(&mut request).await.unwrap();
            assert!(request[..bytes].starts_with(b"GET / HTTP/1.0"));
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
        });

        // The hints `detect` derives for an HTTP port (80/8000/8080).
        let detected = ProtocolDetector::detect_with_port_hint(
            "127.0.0.1",
            port,
            ApplicationProtocol::Http,
            true,
        )
        .await
        .expect("unknown banners on HTTP ports should receive an HTTP probe");
        server.await.unwrap();

        assert_eq!(detected.protocol, ApplicationProtocol::Http);
        assert_eq!(detected.version.as_deref(), Some("HTTP/1.1"));
    }

    #[tokio::test]
    async fn test_detect_by_banner_read_timeout_is_error() {
        let port = spawn_stalling_server(false).await;

        let err = ProtocolDetector::detect_by_banner_with_http_hint("127.0.0.1", port, false)
            .await
            .unwrap_err();

        assert!(matches!(err, crate::TlsError::Timeout { .. }));
    }

    #[tokio::test]
    async fn test_detect_http_read_timeout_is_error() {
        let port = spawn_stalling_server(true).await;
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("test assertion should succeed");

        let err = ProtocolDetector::detect_http(&mut stream)
            .await
            .unwrap_err();

        assert!(matches!(err, crate::TlsError::Timeout { .. }));
    }

    #[test]
    fn test_application_protocol_name_unknown() {
        assert_eq!(ApplicationProtocol::Unknown.name(), "Unknown");
        assert_eq!(ApplicationProtocol::SmtpStartTls.name(), "SMTP+STARTTLS");
    }
}
