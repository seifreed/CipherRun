// FTP STARTTLS Negotiator (AUTH TLS)

use super::protocols::{StarttlsNegotiator, StarttlsProtocol};
use super::response;
use crate::{Result, tls_bail};
use async_trait::async_trait;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

/// Most lines read for one FTP reply before giving up.
const MAX_FTP_REPLY_LINES: usize = 100;

/// Read one FTP reply (RFC 959 section 4.2).
///
/// A multi-line reply starts with `NNN-` and ends with a line starting with
/// the same code followed by a space. Unlike SMTP, the lines in between "may
/// begin with anything" (RFC 959), so banners whose continuation lines carry
/// no code (or another code) must not be rejected as malformed.
async fn read_ftp_reply(reader: &mut BufReader<&mut TcpStream>) -> Result<(u16, String)> {
    let (code, first) = response::read_status_line(reader, "FTP").await?;
    if first.as_bytes().get(3) != Some(&b'-') {
        return Ok((code, first));
    }

    let terminator = format!("{code} ");
    let bare_terminator = code.to_string();
    let mut full = first;
    for _ in 1..MAX_FTP_REPLY_LINES {
        let line = response::read_line(reader).await?;
        full.push_str(&line);
        if line.starts_with(&terminator) || line.trim_end_matches(['\r', '\n']) == bare_terminator {
            return Ok((code, full));
        }
    }
    tls_bail!("FTP reply exceeded {} lines", MAX_FTP_REPLY_LINES);
}

/// FTP STARTTLS negotiator
#[derive(Default)]
pub struct FtpNegotiator;

impl FtpNegotiator {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StarttlsNegotiator for FtpNegotiator {
    async fn negotiate_starttls(&self, stream: &mut TcpStream) -> Result<()> {
        let mut reader = BufReader::new(stream);

        // 1. Read server greeting (220)
        let (code, greeting) = read_ftp_reply(&mut reader).await?;
        if code != 220 {
            tls_bail!(
                "FTP greeting failed: expected 220, got {}",
                response::reply_for_display(&greeting)
            );
        }

        // 2. Send AUTH TLS command
        reader.get_mut().write_all(b"AUTH TLS\r\n").await?;
        reader.get_mut().flush().await?;

        // 3. Read AUTH TLS response (234)
        let (code, response) = read_ftp_reply(&mut reader).await?;
        if code != 234 {
            // The reply ends up in warnings and terminal output: quote it
            // without its line breaks or control characters.
            let response = response::reply_for_display(&response);
            // Some servers return 500/501/502/504 when AUTH TLS is not implemented
            // or not recognized. Treat the command-implementation family as
            // unsupported so callers get a clear "not supported" result instead
            // of a generic protocol failure.
            if matches!(code, 500 | 501 | 502 | 504) {
                tls_bail!(
                    "FTP server does not support AUTH TLS ({}): {}",
                    code,
                    response
                );
            }
            if code == 534 {
                tls_bail!(
                    "FTP server refused AUTH TLS for policy reasons: {}",
                    response
                );
            }
            tls_bail!(
                "FTP AUTH TLS failed: expected 234, got {}: {}",
                code,
                response
            );
        }

        // Nothing may follow the 234 reply before the TLS handshake.
        response::ensure_nothing_pipelined("FTP", reader.buffer())
    }

    fn protocol(&self) -> StarttlsProtocol {
        StarttlsProtocol::FTP
    }

    fn expected_greeting(&self) -> Option<&str> {
        Some("220")
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn test_ftp_negotiator_creation() {
        let negotiator = FtpNegotiator::new();
        assert_eq!(negotiator.protocol(), StarttlsProtocol::FTP);
        assert_eq!(negotiator.expected_greeting(), Some("220"));
    }

    #[test]
    fn default_ftp_negotiator_uses_standard_protocol() {
        let negotiator = FtpNegotiator;
        let defaulted = FtpNegotiator;

        assert_eq!(defaulted.protocol(), negotiator.protocol());
        assert_eq!(
            defaulted.expected_greeting(),
            negotiator.expected_greeting()
        );
    }

    #[tokio::test]
    async fn test_read_response_multiline() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            let _ = server.write_all(b"220-First line\r\n220 Ready\r\n").await;
        });

        let mut reader = BufReader::new(&mut client);
        let (code, response) = response::read_multiline_status(&mut reader, "FTP", 100)
            .await
            .expect("test assertion should succeed");

        assert_eq!(code, 220);
        assert!(response.contains("First line"));
        assert!(response.contains("220 Ready"));
    }

    #[tokio::test]
    async fn test_read_response_invalid() {
        let (mut client, mut server) = tokio::io::duplex(128);
        tokio::spawn(async move {
            let _ = server.write_all(b"12\r\n").await;
        });

        let mut reader = BufReader::new(&mut client);
        let result = response::read_multiline_status(&mut reader, "FTP", 100).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_read_response_single_line() {
        let (mut client, mut server) = tokio::io::duplex(128);
        tokio::spawn(async move {
            let _ = server.write_all(b"220 Ready\r\n").await;
        });

        let mut reader = BufReader::new(&mut client);
        let (code, response) = response::read_multiline_status(&mut reader, "FTP", 100)
            .await
            .expect("test assertion should succeed");
        assert_eq!(code, 220);
        assert!(response.contains("Ready"));
    }

    #[tokio::test]
    async fn test_ftp_negotiate_starttls_not_supported() {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind to localhost");
        let addr = listener
            .local_addr()
            .expect("test listener should have local addr");

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener
                .accept()
                .await
                .expect("test server should accept connection");
            stream
                .write_all(b"220 ready\r\n")
                .await
                .expect("test server should write response");

            let mut buf = [0u8; 16];
            let _ = stream.read(&mut buf).await.expect("test should read data");
            stream
                .write_all(b"502 command not implemented\r\n")
                .await
                .expect("test server should write response");
        });

        let mut client = tokio::net::TcpStream::connect(addr)
            .await
            .expect("test client should connect");
        let negotiator = FtpNegotiator::new();
        let err = negotiator
            .negotiate_starttls(&mut client)
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("does not support"));
        assert!(format!("{err}").contains("502"));

        server.await.expect("test server task should complete");
    }

    #[tokio::test]
    async fn test_ftp_negotiate_starttls_500_not_supported() {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind to localhost");
        let addr = listener
            .local_addr()
            .expect("test listener should have local addr");

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener
                .accept()
                .await
                .expect("test server should accept connection");
            stream
                .write_all(b"220 ready\r\n")
                .await
                .expect("test server should write response");

            let mut buf = [0u8; 16];
            let _ = stream.read(&mut buf).await.expect("test should read data");
            stream
                .write_all(b"500 command not implemented\r\n")
                .await
                .expect("test server should write response");
        });

        let mut client = tokio::net::TcpStream::connect(addr)
            .await
            .expect("test client should connect");
        let negotiator = FtpNegotiator::new();
        let err = negotiator
            .negotiate_starttls(&mut client)
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("does not support"));
        assert!(format!("{err}").contains("(500)"));

        server.await.expect("test server task should complete");
    }

    #[tokio::test]
    async fn test_ftp_negotiate_starttls_502_not_supported_includes_status_code() {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind to localhost");
        let addr = listener
            .local_addr()
            .expect("test listener should have local addr");

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener
                .accept()
                .await
                .expect("test server should accept connection");
            stream
                .write_all(b"220 ready\r\n")
                .await
                .expect("test server should write response");

            let mut buf = [0u8; 16];
            let _ = stream.read(&mut buf).await.expect("test should read data");
            stream
                .write_all(b"502 command not implemented\r\n")
                .await
                .expect("test server should write response");
        });

        let mut client = tokio::net::TcpStream::connect(addr)
            .await
            .expect("test client should connect");
        let negotiator = FtpNegotiator::new();
        let err = negotiator
            .negotiate_starttls(&mut client)
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("does not support"));
        assert!(format!("{err}").contains("(502)"));

        server.await.expect("test server task should complete");
    }

    #[tokio::test]
    async fn test_ftp_negotiate_starttls_534_policy_refused_reports_policy_reason() {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind to localhost");
        let addr = listener
            .local_addr()
            .expect("test listener should have local addr");

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener
                .accept()
                .await
                .expect("test server should accept connection");
            stream
                .write_all(b"220 ready\r\n")
                .await
                .expect("test server should write response");

            let mut buf = [0u8; 16];
            let _ = stream.read(&mut buf).await.expect("test should read data");
            stream
                .write_all(b"534 policy requires TLS first\r\n")
                .await
                .expect("test server should write response");
        });

        let mut client = tokio::net::TcpStream::connect(addr)
            .await
            .expect("test client should connect");
        let negotiator = FtpNegotiator::new();
        let err = negotiator
            .negotiate_starttls(&mut client)
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("policy reasons"));
        assert!(format!("{err}").contains("534"));

        server.await.expect("test server task should complete");
    }

    /// Serve `greeting`, read AUTH TLS, answer `auth_reply`; return the verdict.
    async fn negotiate_with(greeting: &'static [u8], auth_reply: &'static [u8]) -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(greeting).await.unwrap();
            let mut buf = [0u8; 10];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"AUTH TLS\r\n");
            stream.write_all(auth_reply).await.unwrap();
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        let result = FtpNegotiator::new().negotiate_starttls(&mut client).await;
        server.await.unwrap();
        result
    }

    #[tokio::test]
    async fn test_ftp_multiline_greeting_with_uncoded_continuation_lines() {
        // RFC 959 4.2: intermediate lines of a multi-line reply "may begin with
        // anything", including text without a code or another code + space.
        negotiate_with(
            b"220-Welcome to the archive\r\n  free-form banner line\r\n123 numbers inside\r\n220 Ready\r\n",
            b"234-AUTH TLS ok\r\nnegotiating\r\n234\r\n",
        )
        .await
        .expect("RFC 959 multi-line replies must be accepted");
    }

    #[tokio::test]
    async fn test_ftp_refused_auth_tls_is_quoted_without_line_breaks_or_escape_sequences() {
        let err = negotiate_with(b"220 ready\r\n", b"502-\x1b[2Jnope\r\n502 not here\r\n")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("(502): 502-\\u{1b}[2Jnope\\r\\n502 not here"),
            "{err}"
        );
        assert!(!err.contains(['\x1b', '\r', '\n']), "{err:?}");
    }

    /// Serve only `greeting` and return the negotiation error.
    async fn greeting_error(greeting: Vec<u8>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(&greeting).await.unwrap();
            stream
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        let err = FtpNegotiator::new()
            .negotiate_starttls(&mut client)
            .await
            .unwrap_err();
        drop(server.await.unwrap());
        format!("{err}")
    }

    #[tokio::test]
    async fn test_ftp_multiline_reply_without_final_line_is_bounded() {
        let mut greeting = b"220-start\r\n".to_vec();
        greeting.extend(b"more\r\n".repeat(MAX_FTP_REPLY_LINES));
        assert!(
            greeting_error(greeting)
                .await
                .contains("FTP reply exceeded")
        );
    }

    #[tokio::test]
    async fn test_ftp_multiline_greeting_with_wrong_code_fails() {
        let err = greeting_error(b"421-busy\r\n421 later\r\n".to_vec()).await;
        assert!(
            err.contains("expected 220, got 421-busy\\r\\n421 later"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn test_ftp_bytes_pipelined_after_auth_tls_reply_fail_negotiation() {
        let err = negotiate_with(b"220 ready\r\n", b"234 AUTH TLS ok\r\n200 extra\r\n")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("11 unexpected byte(s) after the STARTTLS reply"),
            "{err}"
        );
    }
}
