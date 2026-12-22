// SMTP STARTTLS Negotiator

use super::protocols::{StarttlsNegotiator, StarttlsProtocol};
use super::text_protocol::{
    CapabilityCommand, CapabilityConfig, CapabilityResponseStyle, GreetingStyle, SuccessCheck,
    TextProtocolConfig,
};
use crate::Result;
use async_trait::async_trait;

const CONFIG: TextProtocolConfig = TextProtocolConfig {
    protocol_name: "SMTP",
    protocol: StarttlsProtocol::SMTP,
    // RFC 5321 §4.2 permits a multiline 220 greeting (e.g. Postfix/Exchange
    // banners). A single-line read would leave the continuation lines buffered
    // and misparse them as the EHLO response, falsely reporting STARTTLS absent.
    greeting: GreetingStyle::MultilineStatus(220),
    capability: Some(CapabilityConfig {
        command: CapabilityCommand::WithHostname("EHLO {}\r\n"),
        starttls_marker: "STARTTLS",
        response_style: CapabilityResponseStyle::MultiLineStatus { code: 250 },
    }),
    starttls_command: b"STARTTLS\r\n",
    success: SuccessCheck::StatusCode(220),
};

/// SMTP STARTTLS negotiator
pub struct SmtpNegotiator {
    hostname: String,
}

impl SmtpNegotiator {
    pub fn new(hostname: String) -> Self {
        Self { hostname }
    }
}

#[async_trait]
impl StarttlsNegotiator for SmtpNegotiator {
    async fn negotiate_starttls(&self, stream: &mut tokio::net::TcpStream) -> Result<()> {
        super::text_protocol::negotiate(&CONFIG, &self.hostname, stream).await
    }

    fn protocol(&self) -> StarttlsProtocol {
        StarttlsProtocol::SMTP
    }

    fn expected_greeting(&self) -> Option<&str> {
        Some("220")
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::starttls::response;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};

    async fn read_smtp_status(response_bytes: &'static [u8]) -> Result<(u16, String)> {
        let (mut client, mut server) = tokio::io::duplex(64);

        let writer = tokio::spawn(async move {
            server
                .write_all(response_bytes)
                .await
                .expect("test server should write response");
        });

        let mut reader = BufReader::new(&mut client);
        let result = response::read_status_line(&mut reader, "SMTP").await;

        writer.await.expect("test server task should complete");
        result
    }

    async fn negotiate_with_smtp_server(
        greeting: &'static [u8],
        ehlo_response: &'static [u8],
        starttls_response: Option<&'static [u8]>,
    ) -> Result<()> {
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
                .write_all(greeting)
                .await
                .expect("test server should write response");

            let mut buffer = vec![0u8; 256];
            let _ = stream
                .read(&mut buffer)
                .await
                .expect("test should read EHLO");
            stream
                .write_all(ehlo_response)
                .await
                .expect("test server should write EHLO response");

            if let Some(response) = starttls_response {
                let _ = stream
                    .read(&mut buffer)
                    .await
                    .expect("test should read STARTTLS");
                stream
                    .write_all(response)
                    .await
                    .expect("test server should write STARTTLS response");
            } else {
                let _ = stream.read(&mut buffer).await;
            }
        });

        let mut client = TcpStream::connect(addr)
            .await
            .expect("test client should connect");
        let result = SmtpNegotiator::new("example.com".to_string())
            .negotiate_starttls(&mut client)
            .await;
        drop(client);

        server.await.expect("test server task should complete");
        result
    }

    #[test]
    fn test_smtp_negotiator_creation() {
        let negotiator = SmtpNegotiator::new("example.com".to_string());
        assert_eq!(negotiator.protocol(), StarttlsProtocol::SMTP);
        assert_eq!(negotiator.expected_greeting(), Some("220"));
    }

    #[tokio::test]
    async fn test_smtp_read_response_rejects_invalid_lines() {
        for (response, expected) in [
            (b"a\n".as_slice(), "too short"),
            (b"xx0 Invalid\r\n".as_slice(), "status code"),
        ] {
            let err = read_smtp_status(response).await.unwrap_err();
            assert!(format!("{err}").contains(expected));
        }
    }

    #[tokio::test]
    async fn test_smtp_read_response_valid_code() {
        let (code, line) = read_smtp_status(b"220 Ready\r\n")
            .await
            .expect("test assertion should succeed");
        assert_eq!(code, 220);
        assert!(line.contains("Ready"));
    }

    #[tokio::test]
    async fn test_smtp_negotiate_starttls_success() {
        let result = negotiate_with_smtp_server(
            b"220 ready\r\n",
            b"250-localhost\r\n250-STARTTLS\r\n250 OK\r\n",
            Some(b"220 Ready to start TLS\r\n"),
        )
        .await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_smtp_negotiate_starttls_succeeds_with_multiline_greeting() {
        // Multiline 220 banner (RFC 5321 §4.2): continuation lines use a
        // dash after the code, the final line a space. A single-line read
        // would leave the trailing lines buffered and break EHLO parsing.
        let result = negotiate_with_smtp_server(
            b"220-mail.example.com ESMTP Postfix\r\n220-banner line\r\n220 ready\r\n",
            b"250-localhost\r\n250-STARTTLS\r\n250 OK\r\n",
            Some(b"220 Ready to start TLS\r\n"),
        )
        .await;
        assert!(
            result.is_ok(),
            "multiline 220 greeting must not break STARTTLS detection: {result:?}"
        );
    }

    #[tokio::test]
    async fn test_smtp_rate_limited_starttls_reports_sanitized_server_reply() {
        // Postfix smtpd_client_new_tls_session_rate_limit refuses STARTTLS
        // with 454. The reply is quoted in warnings: no CRLF, no raw escapes.
        let err = negotiate_with_smtp_server(
            b"220 mx ESMTP Postfix\r\n",
            b"250-mx\r\n250 STARTTLS\r\n",
            Some(b"454 4.7.0 Error: too many new TLS sessions \x1b[31mx\r\n"),
        )
        .await
        .expect_err("454 must fail the negotiation");
        let message = err.to_string();
        assert!(
            message.contains("Expected 220, got 454: 454 4.7.0 Error: too many new TLS sessions")
        );
        assert!(message.contains("\\u{1b}[31mx"), "{message:?}");
        assert!(!message.contains('\x1b') && !message.contains('\r') && !message.contains('\n'));
    }

    #[tokio::test]
    async fn test_smtp_does_not_treat_nostarttls_as_starttls_capability() {
        let err = negotiate_with_smtp_server(
            b"220 ready\r\n",
            b"250-localhost\r\n250-NOSTARTTLS\r\n250 OK\r\n",
            None,
        )
        .await
        .expect_err("NOSTARTTLS must not enable STARTTLS");
        assert!(format!("{err}").contains("does not support STARTTLS"));
    }

    #[tokio::test]
    async fn test_smtp_multiline_starttls_reply_is_read_to_its_final_line() {
        // RFC 5321 section 4.2.1: the 220 STARTTLS reply may span lines. Its
        // continuation lines must be consumed, not left for the TLS handshake.
        negotiate_with_smtp_server(
            b"220 ready\r\n",
            b"250-localhost\r\n250 STARTTLS\r\n",
            Some(b"220-2.0.0 Ready to start TLS\r\n220-policy note\r\n220 go ahead\r\n"),
        )
        .await
        .expect("multi-line 220 STARTTLS reply must succeed");
    }

    #[tokio::test]
    async fn test_smtp_multiline_refusal_is_quoted_whole() {
        let err = negotiate_with_smtp_server(
            b"220 ready\r\n",
            b"250-localhost\r\n250 STARTTLS\r\n",
            Some(b"454-4.7.0 TLS not available\r\n454 4.7.0 try later\r\n"),
        )
        .await
        .expect_err("454 must fail")
        .to_string();
        assert!(
            err.contains(
                "Expected 220, got 454: 454-4.7.0 TLS not available\\r\\n454 4.7.0 try later"
            ),
            "{err}"
        );
    }

    #[tokio::test]
    async fn test_smtp_bytes_pipelined_after_starttls_reply_fail_negotiation() {
        // A server (or MITM) that sends plaintext after "220" before the
        // ClientHello: those bytes must not be dropped or fed to TLS.
        let err = negotiate_with_smtp_server(
            b"220 ready\r\n",
            b"250-localhost\r\n250 STARTTLS\r\n",
            Some(b"220 Ready to start TLS\r\n250 injected\r\n"),
        )
        .await
        .expect_err("pipelined plaintext must fail the negotiation")
        .to_string();
        assert!(
            err.contains("14 unexpected byte(s) after the STARTTLS reply"),
            "{err}"
        );
        assert!(err.contains("250 injected"), "{err}");
    }
}
