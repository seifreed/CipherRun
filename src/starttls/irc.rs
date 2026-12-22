// IRC (Internet Relay Chat) STARTTLS Negotiator
// RFC 2812 + STARTTLS extension

use super::protocols::{StarttlsNegotiator, StarttlsProtocol};
use super::response;
use crate::Result;
use async_trait::async_trait;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

/// IRC STARTTLS negotiator
#[derive(Default)]
pub struct IrcNegotiator;

impl IrcNegotiator {
    pub fn new() -> Self {
        Self
    }

    async fn read_response(reader: &mut BufReader<&mut TcpStream>) -> Result<String> {
        response::read_line(reader).await
    }
}

#[async_trait]
impl StarttlsNegotiator for IrcNegotiator {
    async fn negotiate_starttls(&self, stream: &mut TcpStream) -> Result<()> {
        let mut reader = BufReader::new(stream);

        // Send CAP LS to list capabilities
        reader.get_mut().write_all(b"CAP LS\r\n").await?;
        reader.get_mut().flush().await?;

        // Read capability list
        // IRC CAP LS can be multi-line: "CAP * LS * :cap1 cap2" (asterisk = more lines follow)
        // Final line: "CAP * LS :cap3 cap4" (no asterisk = last line)
        let mut starttls_supported = false;
        const MAX_CAP_LINES: usize = 50;
        let mut line_count = 0;
        loop {
            let response = Self::read_response(&mut reader).await?;
            line_count += 1;

            // Only CAP replies list capabilities: a NOTICE mentioning "tls"
            // in its text must not count as the server offering STARTTLS.
            if is_cap_line(&response) && has_irc_capability(&response, "tls") {
                starttls_supported = true;
            }

            // Break on the final CAP LS line (no asterisk before the colon)
            // Multi-line continuation has "CAP * LS *" while final has "CAP * LS :"
            if is_final_cap_ls_response(&response) {
                break;
            }

            if line_count >= MAX_CAP_LINES {
                return Err(crate::error::TlsError::ParseError {
                    message: format!(
                        "IRC CAP LS response exceeded {} lines without a final line",
                        MAX_CAP_LINES
                    ),
                });
            }
        }

        if !starttls_supported {
            return Err(crate::error::TlsError::StarttlsError {
                protocol: "IRC".to_string(),
                details: "Server does not support STARTTLS".to_string(),
            });
        }

        // Request STARTTLS capability
        reader.get_mut().write_all(b"STARTTLS\r\n").await?;
        reader.get_mut().flush().await?;

        // Read STARTTLS response.
        // Numeric 670 (RPL_STARTTLS) = proceed with TLS; 691 (ERR_STARTTLS) = failure.
        // Servers routinely interleave unrelated lines (NOTICE "*** Looking up
        // your hostname", PING, ...) before the numeric, so keep reading until a
        // decisive reply arrives, bounded by a line limit.
        const MAX_STARTTLS_REPLY_LINES: usize = 50;
        for _ in 0..MAX_STARTTLS_REPLY_LINES {
            let response = Self::read_response(&mut reader).await?;
            match classify_starttls_reply(&response) {
                StarttlsReply::Proceed => {
                    // Nothing may follow 670 before the TLS handshake.
                    return response::ensure_nothing_pipelined("IRC", reader.buffer());
                }
                StarttlsReply::Failed => {
                    return Err(crate::error::TlsError::StarttlsError {
                        protocol: "IRC".to_string(),
                        details: format!(
                            "STARTTLS failed: {}",
                            response::reply_for_display(&response)
                        ),
                    });
                }
                StarttlsReply::Unrelated => {
                    tracing::debug!(
                        event = "starttls.irc.unrelated_line_skipped",
                        "skipping IRC line while awaiting STARTTLS reply"
                    );
                }
            }
        }

        Err(crate::error::TlsError::ParseError {
            message: format!(
                "IRC STARTTLS reply not received within {} lines",
                MAX_STARTTLS_REPLY_LINES
            ),
        })
    }

    fn protocol(&self) -> StarttlsProtocol {
        StarttlsProtocol::IRC
    }
}

/// The command field of an IRC line.
///
/// IRC messages are `[':' <source> SPACE] <command> SPACE <params>`. For server
/// replies `<command>` is a 3-digit numeric. Returning the positional field
/// (rather than substring-matching the whole line) keeps trailing free-form
/// text or a hostname containing the digits from triggering a false match.
fn irc_command(response: &str) -> Option<&str> {
    let mut tokens = response.split_whitespace();
    let first = tokens.next()?;
    if first.starts_with(':') {
        tokens.next()
    } else {
        Some(first)
    }
}

/// How a line received after `STARTTLS` bears on the negotiation.
#[derive(Debug, PartialEq, Eq)]
enum StarttlsReply {
    /// RPL_STARTTLS (670): the server is ready for the TLS handshake.
    Proceed,
    /// ERR_STARTTLS (691), any other 4xx/5xx error numeric or `ERROR`.
    Failed,
    /// NOTICE, PING and other lines that do not answer the command.
    Unrelated,
}

fn classify_starttls_reply(response: &str) -> StarttlsReply {
    let Some(command) = irc_command(response) else {
        return StarttlsReply::Unrelated;
    };
    if command == "670" {
        return StarttlsReply::Proceed;
    }
    let is_error_numeric = command.len() == 3
        && command
            .parse::<u16>()
            .is_ok_and(|numeric| (400..600).contains(&numeric));
    if command == "691" || is_error_numeric || command.eq_ignore_ascii_case("ERROR") {
        StarttlsReply::Failed
    } else {
        StarttlsReply::Unrelated
    }
}

fn is_cap_line(response: &str) -> bool {
    irc_command(response).is_some_and(|command| command.eq_ignore_ascii_case("CAP"))
}

fn is_final_cap_ls_response(response: &str) -> bool {
    if !is_cap_line(response) {
        return false;
    }
    let mut tokens = response.split_whitespace();
    if tokens.next().is_some_and(|first| first.starts_with(':')) {
        tokens.next();
    }

    let mut saw_ls = false;
    for token in tokens {
        if !saw_ls {
            if token.eq_ignore_ascii_case("LS") {
                saw_ls = true;
            }
            continue;
        }

        return token != "*";
    }

    saw_ls
}

fn has_irc_capability(response: &str, capability: &str) -> bool {
    let capability_list = response
        .rsplit_once(':')
        .map(|(_, list)| list)
        .unwrap_or(response);

    capability_list
        .split_whitespace()
        .any(|token| token.eq_ignore_ascii_case(capability))
}

/// IRCS is IRC with implicit TLS (not STARTTLS)
/// This is just a marker implementation
#[derive(Default)]
pub struct IrcsNegotiator;

impl IrcsNegotiator {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StarttlsNegotiator for IrcsNegotiator {
    async fn negotiate_starttls(&self, _stream: &mut TcpStream) -> Result<()> {
        // IRCS uses implicit TLS, no STARTTLS negotiation needed
        // Connection should already be TLS from the start
        Ok(())
    }

    fn protocol(&self) -> StarttlsProtocol {
        StarttlsProtocol::IRCS
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncBufReadExt;
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;

    #[test]
    fn test_irc_negotiator_creation() {
        let negotiator = IrcNegotiator::new();
        assert_eq!(negotiator.protocol(), StarttlsProtocol::IRC);
    }

    #[test]
    fn test_ircs_negotiator_creation() {
        let negotiator = IrcsNegotiator::new();
        assert_eq!(negotiator.protocol(), StarttlsProtocol::IRCS);
    }

    async fn spawn_irc_server() -> (u16, JoinHandle<()>) {
        spawn_irc_server_with_responses(
            b"CAP * LS :multi-prefix tls\r\n",
            Some(b":server 670 Begin TLS\r\n"),
        )
        .await
    }

    async fn spawn_irc_server_with_cap_line(cap_line: &'static [u8]) -> (u16, JoinHandle<()>) {
        spawn_irc_server_with_responses(cap_line, Some(b":server 670 Begin TLS\r\n")).await
    }

    async fn spawn_irc_server_with_responses(
        cap_line: &'static [u8],
        starttls_response: Option<&'static [u8]>,
    ) -> (u16, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener.local_addr().expect("local addr").port();

        let handle = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("client should connect");
            let mut reader = BufReader::new(&mut socket);
            let mut line = String::new();

            let _ = reader.read_line(&mut line).await;
            let _ = reader.get_mut().write_all(cap_line).await;
            let _ = reader.get_mut().flush().await;

            if let Some(response) = starttls_response {
                line.clear();
                let _ = reader.read_line(&mut line).await;
                let _ = reader.get_mut().write_all(response).await;
                let _ = reader.get_mut().flush().await;
            }
        });

        (port, handle)
    }

    async fn negotiate_irc_port(port: u16) -> Result<()> {
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("test assertion should succeed");
        IrcNegotiator::new().negotiate_starttls(&mut stream).await
    }

    #[tokio::test]
    async fn test_irc_negotiation_success() {
        let (port, handle) = spawn_irc_server().await;

        negotiate_irc_port(port)
            .await
            .expect("test assertion should succeed");

        let _ = handle.await;
    }

    #[tokio::test]
    async fn test_irc_negotiation_accepts_lowercase_cap_ls_final_line() {
        let (port, handle) =
            spawn_irc_server_with_cap_line(b"cap * ls :multi-prefix tls\r\n").await;

        tokio::time::timeout(
            std::time::Duration::from_millis(250),
            negotiate_irc_port(port),
        )
        .await
        .expect("negotiation should not wait for more CAP LS lines")
        .expect("test assertion should succeed");

        let _ = handle.await;
    }

    #[tokio::test]
    async fn test_irc_negotiation_does_not_treat_notls_as_tls_capability() {
        let (port, handle) =
            spawn_irc_server_with_responses(b"CAP * LS :multi-prefix notls\r\n", None).await;

        let result = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            negotiate_irc_port(port),
        )
        .await
        .expect("negotiation should not wait for STARTTLS");

        assert!(
            result.is_err(),
            "notls must not be accepted as the tls capability"
        );

        let _ = handle.await;
    }

    #[tokio::test]
    async fn test_irc_negotiation_rejects_unfinished_cap_ls_response() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener.local_addr().expect("local addr").port();

        let handle = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("client should connect");
            let mut reader = BufReader::new(&mut socket);
            let mut line = String::new();

            let _ = reader.read_line(&mut line).await;
            for _ in 0..50 {
                let _ = reader.get_mut().write_all(b"CAP * LS * :tls\r\n").await;
            }
            let _ = reader.get_mut().flush().await;
        });

        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("test assertion should succeed");

        let negotiator = IrcNegotiator::new();
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            negotiator.negotiate_starttls(&mut stream),
        )
        .await
        .expect("negotiation should not wait after CAP line limit");

        let error = result.expect_err("unfinished CAP LS response must not proceed to STARTTLS");
        assert!(
            error.to_string().contains("exceeded 50 lines"),
            "expected CAP LS line-limit error, got: {error}"
        );

        let _ = handle.await;
    }

    #[tokio::test]
    async fn test_ircs_negotiation_noop() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener.local_addr().expect("local addr").port();

        let handle = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("test assertion should succeed");
        let negotiator = IrcsNegotiator::new();
        negotiator
            .negotiate_starttls(&mut stream)
            .await
            .expect("test assertion should succeed");

        let _ = handle.await;
    }

    #[test]
    fn test_classify_starttls_reply_uses_positional_command() {
        assert_eq!(classify_starttls_reply(""), StarttlsReply::Unrelated);
        assert_eq!(classify_starttls_reply(":irc"), StarttlsReply::Unrelated);
        // Success: 670 is the reply numeric after the :source prefix.
        assert_eq!(
            classify_starttls_reply(":irc.example.net 670 nick :Proceed with TLS\r\n"),
            StarttlsReply::Proceed
        );
        // Numeric with no source prefix is still matched.
        assert_eq!(
            classify_starttls_reply("670 :ok\r\n"),
            StarttlsReply::Proceed
        );
        // Failure 691 whose trailing text mentions a port containing "670" must
        // NOT be treated as success.
        assert_eq!(
            classify_starttls_reply(":irc.example.net 691 * :STARTTLS failed on port 6670\r\n"),
            StarttlsReply::Failed
        );
        // A hostname containing the digits must not match either.
        assert_eq!(
            classify_starttls_reply(":670.irc.example 691 :no\r\n"),
            StarttlsReply::Failed
        );
        assert_eq!(
            classify_starttls_reply(":irc 421 * STARTTLS :Unknown command\r\n"),
            StarttlsReply::Failed
        );
        assert_eq!(
            classify_starttls_reply("ERROR :Closing link\r\n"),
            StarttlsReply::Failed
        );
        assert_eq!(
            classify_starttls_reply(":irc NOTICE * :*** Looking up your hostname\r\n"),
            StarttlsReply::Unrelated
        );
        assert_eq!(
            classify_starttls_reply("PING :irc.example.net\r\n"),
            StarttlsReply::Unrelated
        );
        // A non-error numeric (001 welcome, 3-digit but outside 4xx/5xx) and a
        // 4-digit token are not decisive.
        assert_eq!(
            classify_starttls_reply(":irc 001 nick :Welcome\r\n"),
            StarttlsReply::Unrelated
        );
        assert_eq!(
            classify_starttls_reply(":irc 4210 nick :odd\r\n"),
            StarttlsReply::Unrelated
        );
    }

    #[tokio::test]
    async fn test_irc_negotiation_skips_notice_before_670() {
        let (port, handle) = spawn_irc_server_with_responses(
            b":irc NOTICE * :*** Looking up your hostname\r\nCAP * LS :multi-prefix tls\r\n",
            Some(b":irc NOTICE * :*** Found your hostname\r\nPING :irc\r\n:irc 670 * :STARTTLS successful\r\n"),
        )
        .await;

        negotiate_irc_port(port)
            .await
            .expect("unrelated lines before RPL_STARTTLS must not fail the negotiation");

        let _ = handle.await;
    }

    #[tokio::test]
    async fn test_irc_negotiation_skips_notice_before_691_and_escapes_reply() {
        let (port, handle) = spawn_irc_server_with_responses(
            b"CAP * LS :tls\r\n",
            Some(b":irc NOTICE * :hello\r\n:irc 691 * :STARTTLS \x1b[31mfailed\r\n"),
        )
        .await;

        let error = negotiate_irc_port(port)
            .await
            .expect_err("ERR_STARTTLS after a NOTICE must fail");
        let text = error.to_string();
        assert!(text.contains("691"), "error should quote the reply: {text}");
        assert!(
            !text.contains('\x1b'),
            "control bytes must be escaped: {text}"
        );

        let _ = handle.await;
    }

    #[tokio::test]
    async fn test_irc_negotiation_ignores_tls_word_in_notice_during_cap_ls() {
        let (port, handle) = spawn_irc_server_with_responses(
            b":irc NOTICE * :we support tls\r\nCAP * LS :multi-prefix\r\n",
            None,
        )
        .await;

        let error = negotiate_irc_port(port)
            .await
            .expect_err("a NOTICE mentioning tls is not a capability");
        assert!(error.to_string().contains("does not support STARTTLS"));

        let _ = handle.await;
    }

    #[tokio::test]
    async fn test_irc_negotiation_bounds_lines_awaiting_starttls_reply() {
        let notices: &'static [u8] = b":irc NOTICE * :x\r\n".repeat(50).leak();
        let (port, handle) =
            spawn_irc_server_with_responses(b"CAP * LS :tls\r\n", Some(notices)).await;

        let error = negotiate_irc_port(port)
            .await
            .expect_err("no decisive reply within the limit must fail");
        assert!(
            error.to_string().contains("not received within 50 lines"),
            "got: {error}"
        );

        let _ = handle.await;
    }

    #[test]
    fn test_final_cap_ls_response_matches_positional_command_only() {
        assert!(!is_final_cap_ls_response(""));
        assert!(is_final_cap_ls_response("CAP * LS :multi-prefix tls\r\n"));
        assert!(is_final_cap_ls_response(
            ":irc.example.net CAP * LS :multi-prefix tls\r\n"
        ));
        assert!(!is_final_cap_ls_response("CAP * LS * :multi-prefix\r\n"));
        assert!(!is_final_cap_ls_response(
            ":irc.example.net NOTICE * :cap docs include ls examples\r\n"
        ));
        assert!(is_final_cap_ls_response("CAP * LS"));
    }

    #[tokio::test]
    async fn test_irc_negotiation_rejects_error_numeric_mentioning_670_in_text() {
        let (port, handle) = spawn_irc_server_with_responses(
            b"CAP * LS :multi-prefix tls\r\n",
            Some(b":irc 691 * :STARTTLS failed on port 6670\r\n"),
        )
        .await;

        let result = negotiate_irc_port(port).await;
        assert!(
            result.is_err(),
            "ERR_STARTTLS 691 must not be accepted just because its text mentions 670"
        );

        let _ = handle.await;
    }

    #[tokio::test]
    async fn test_irc_negotiation_missing_starttls() {
        let (port, handle) =
            spawn_irc_server_with_responses(b"CAP * LS :multi-prefix\r\n", None).await;

        let result = negotiate_irc_port(port).await;
        assert!(result.is_err());

        let _ = handle.await;
    }

    #[tokio::test]
    async fn test_irc_read_response_line() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener.local_addr().expect("local addr").port();

        let handle = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("client should connect");
            let _ = socket.write_all(b"CAP * LS :tls\r\n").await;
        });

        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("test assertion should succeed");
        let mut reader = BufReader::new(&mut stream);
        let line = IrcNegotiator::read_response(&mut reader)
            .await
            .expect("test assertion should succeed");
        assert!(line.contains("CAP"));

        let _ = handle.await;
    }

    #[tokio::test]
    async fn test_irc_bytes_pipelined_after_670_fail_negotiation() {
        let (port, handle) = spawn_irc_server_with_responses(
            b"CAP * LS :tls\r\n",
            Some(b":server 670 Begin TLS\r\nPING :x\r\n"),
        )
        .await;
        let err = negotiate_irc_port(port).await.unwrap_err().to_string();
        handle.await.expect("server task");
        assert!(
            err.contains("9 unexpected byte(s) after the STARTTLS reply"),
            "{err}"
        );
    }
}
