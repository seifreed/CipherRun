// Shared STARTTLS response reading utilities
//
// These functions eliminate duplication across protocol-specific STARTTLS modules.
// All protocol negotiators should use these instead of implementing their own.

use crate::Result;
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};

/// Maximum line length for protocol responses (generous limit per RFC 5321).
const MAX_LINE_LENGTH: usize = 4096;

/// Read a single line from a buffered async reader.
///
/// Returns the raw line including any trailing CRLF.
/// Used by IMAP, POP3, Sieve, and as a building block for status-code protocols.
pub async fn read_line<S>(reader: &mut BufReader<&mut S>) -> Result<String>
where
    S: AsyncRead + Unpin,
{
    let mut bytes = Vec::new();
    loop {
        let (take, done) = {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                if bytes.is_empty() {
                    return Err(crate::error::TlsError::ConnectionClosed {
                        details: "Connection closed while reading STARTTLS response line"
                            .to_string(),
                    });
                }
                return Err(crate::error::TlsError::ParseError {
                    message: "STARTTLS response line ended without newline".to_string(),
                });
            }

            let newline_pos = available.iter().position(|&byte| byte == b'\n');
            let take = newline_pos.map_or(available.len(), |pos| pos + 1);
            // `bytes` is bounded by MAX_LINE_LENGTH on every previous
            // iteration, and `take` never exceeds `available.len()`. Comparing
            // against the remaining capacity avoids an overflow-prone addition.
            if take > MAX_LINE_LENGTH.saturating_sub(bytes.len()) {
                return Err(crate::error::TlsError::ParseError {
                    message: format!(
                        "STARTTLS response line too long: exceeds {} bytes",
                        MAX_LINE_LENGTH
                    ),
                });
            }

            // `take` comes from the newline position or `available.len()`.
            bytes.extend_from_slice(&available[..take]);
            (take, newline_pos.is_some())
        };

        reader.consume(take);
        if done {
            break;
        }
    }

    // Replies are ASCII by the RFCs, but banners and reply texts in the wild
    // carry Latin-1 (e.g. a localised Postfix or vsftpd banner). Only status
    // codes and ASCII keywords decide the negotiation, so decode lossily
    // instead of failing it, as OpenSSL's `s_client -starttls` does.
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Read a single line and parse a 3-digit status code from its prefix.
///
/// Returns `(status_code, full_line)`.
/// Fails if the line is shorter than 3 bytes, exceeds `MAX_LINE_LENGTH`,
/// or the prefix is not a valid u16.
///
/// Used by SMTP, FTP, LMTP, NNTP.
pub async fn read_status_line<S>(
    reader: &mut BufReader<&mut S>,
    protocol_name: &str,
) -> Result<(u16, String)>
where
    S: AsyncRead + Unpin,
{
    let line = read_line(reader).await?;

    if line.len() < 3 {
        return Err(crate::error::TlsError::ParseError {
            message: format!("Invalid {} response: too short", protocol_name),
        });
    }

    // Parse the 3-byte status code via bytes: slicing `line[0..3]` would panic if
    // a multi-byte UTF-8 character crosses byte index 3 (e.g. a hostile greeting
    // beginning with a non-ASCII char). Byte slicing is panic-free; non-digit or
    // non-UTF-8 prefixes fall through to the ParseError below.
    let code: u16 = line
        .as_bytes()
        .get(..3)
        .and_then(|prefix| std::str::from_utf8(prefix).ok())
        .and_then(|prefix| prefix.parse().ok())
        .ok_or_else(|| crate::error::TlsError::ParseError {
            message: format!("Invalid {} status code", protocol_name),
        })?;

    if let Some(separator) = line.as_bytes().get(3)
        && !matches!(separator, b' ' | b'-' | b'\r' | b'\n')
    {
        return Err(crate::error::TlsError::ParseError {
            message: format!("Invalid {} status separator", protocol_name),
        });
    }

    Ok((code, line))
}

/// Read a multi-line status response (FTP/SMTP style).
///
/// Continuation lines have format `NNN-text`, final line has `NNN text`.
/// Returns `(status_code, accumulated_response)`.
///
/// `max_lines` caps iterations to prevent infinite loops from malicious servers.
pub async fn read_multiline_status<S>(
    reader: &mut BufReader<&mut S>,
    protocol_name: &str,
    max_lines: usize,
) -> Result<(u16, String)>
where
    S: AsyncRead + Unpin,
{
    let mut full_response = String::new();
    let mut first_code = 0u16;
    let mut saw_final_line = false;

    for line_count in 0..max_lines {
        let (code, line) = read_status_line(reader, protocol_name).await?;

        if line_count == 0 {
            first_code = code;
        } else if code != first_code {
            return Err(crate::error::TlsError::ParseError {
                message: format!(
                    "{} multi-line response status code changed from {} to {}",
                    protocol_name, first_code, code
                ),
            });
        }

        full_response.push_str(&line);

        // Final line: "NNN " or bare "NNN\r\n" / "NNN\n" (not dash).
        // Compare the 4th byte directly so a multi-byte char there cannot panic.
        if matches!(line.as_bytes().get(3), Some(b' ' | b'\r' | b'\n')) {
            saw_final_line = true;
            break;
        }
    }

    if !saw_final_line {
        return Err(crate::error::TlsError::ParseError {
            message: format!(
                "{} multi-line response exceeded {} lines without a final line",
                protocol_name, max_lines
            ),
        });
    }

    Ok((first_code, full_response))
}

/// Fail if the server sent bytes after its STARTTLS success reply.
///
/// The TLS server never speaks first, so anything already buffered after the
/// final reply line is plaintext the server (or a man in the middle) pipelined
/// before the handshake: dropping it silently would hide it, and passing it to
/// the TLS stack would corrupt the handshake (the CVE-2011-0411 class).
pub(super) fn ensure_nothing_pipelined(protocol_name: &str, buffered: &[u8]) -> Result<()> {
    if buffered.is_empty() {
        return Ok(());
    }
    let preview = String::from_utf8_lossy(&buffered[..buffered.len().min(64)]);
    Err(crate::error::TlsError::StarttlsError {
        protocol: protocol_name.to_string(),
        details: format!(
            "server sent {} unexpected byte(s) after the STARTTLS reply, before the TLS handshake: {}",
            buffered.len(),
            reply_for_display(&preview)
        ),
    })
}

/// A server reply quoted in an error ends up in warnings and terminal
/// output: drop the line ending and escape control characters so a reply
/// cannot inject terminal escape sequences or break the line.
pub(super) fn reply_for_display(line: &str) -> String {
    line.trim_end_matches(['\r', '\n'])
        .chars()
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io,
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf};

    struct FailingReader;

    impl AsyncRead for FailingReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::other("reader failure")))
        }
    }

    fn response_client(capacity: usize, response: Vec<u8>) -> tokio::io::DuplexStream {
        let (client, mut server) = tokio::io::duplex(capacity);
        tokio::spawn(async move {
            server
                .write_all(&response)
                .await
                .expect("test should write data");
        });
        client
    }

    #[tokio::test]
    async fn test_read_line_returns_full_line() {
        let mut client = response_client(128, b"hello world\r\n".to_vec());
        let mut reader = BufReader::new(&mut client);
        let line = read_line(&mut reader)
            .await
            .expect("read_line should succeed");
        assert_eq!(line, "hello world\r\n");
    }

    #[tokio::test]
    async fn test_read_line_rejects_connection_closed_without_data() {
        let (mut client, server) = tokio::io::duplex(16);
        drop(server);

        let mut reader = BufReader::new(&mut client);
        let err = read_line(&mut reader)
            .await
            .expect_err("closed connection should not be an empty line");
        assert!(format!("{err}").contains("Connection closed"));
    }

    #[tokio::test]
    async fn test_read_line_propagates_reader_error() {
        let mut stream = FailingReader;
        let mut reader = BufReader::new(&mut stream);
        let err = read_line(&mut reader)
            .await
            .expect_err("reader failures should be propagated");
        assert!(format!("{err}").contains("reader failure"));
    }

    #[tokio::test]
    async fn test_read_line_rejects_unterminated_line() {
        let mut client = response_client(16, b"220".to_vec());
        let mut reader = BufReader::new(&mut client);
        let err = read_line(&mut reader)
            .await
            .expect_err("unterminated line should fail");
        assert!(format!("{err}").contains("without newline"));
    }

    #[tokio::test]
    async fn test_read_line_decodes_latin1_text_lossily() {
        let mut client = response_client(64, b"220 mail ESMTP Gr\xfc\xdfe\r\n".to_vec());
        let mut reader = BufReader::new(&mut client);

        let line = read_line(&mut reader)
            .await
            .expect("a Latin-1 banner must not fail the negotiation");

        assert_eq!(line, "220 mail ESMTP Gr\u{fffd}\u{fffd}e\r\n");
    }

    #[tokio::test]
    async fn test_status_line_with_latin1_text_keeps_its_code() {
        let mut client = response_client(64, b"220-Willkommen f\xfcr Mail\r\n".to_vec());
        let mut reader = BufReader::new(&mut client);

        let (code, _) = read_status_line(&mut reader, "SMTP")
            .await
            .expect("Latin-1 reply text must still parse");

        assert_eq!(code, 220);
    }

    #[tokio::test]
    async fn test_read_line_rejects_line_over_limit_without_newline() {
        let mut client = response_client(MAX_LINE_LENGTH + 8, vec![b'a'; MAX_LINE_LENGTH + 1]);
        let mut reader = BufReader::new(&mut client);
        let err = read_line(&mut reader).await.unwrap_err();
        assert!(format!("{err}").contains("too long"));
    }

    #[tokio::test]
    async fn test_read_status_line_valid() {
        let mut client = response_client(128, b"220 Ready\r\n".to_vec());
        let mut reader = BufReader::new(&mut client);
        let (code, line) = read_status_line(&mut reader, "TEST")
            .await
            .expect("read_status_line should succeed");
        assert_eq!(code, 220);
        assert!(line.contains("Ready"));
    }

    #[tokio::test]
    async fn test_read_status_line_rejects_invalid_lines() {
        for (line, expected) in [
            (b"a\n".to_vec(), "too short"),
            (
                "a\u{1D400}xx\r\n".as_bytes().to_vec(),
                "Invalid TEST status code",
            ),
            (b"220Ready\r\n".to_vec(), "status separator"),
            (
                "250\u{1D400}cont\r\n".as_bytes().to_vec(),
                "status separator",
            ),
            (b"abc Invalid\r\n".to_vec(), "status code"),
        ] {
            let mut client = response_client(64, line);
            let mut reader = BufReader::new(&mut client);
            let err = read_status_line(&mut reader, "TEST").await.unwrap_err();
            assert!(format!("{err}").contains(expected));
        }
    }

    #[tokio::test]
    async fn test_read_multiline_status() {
        let mut client = response_client(1024, b"220-First line\r\n220 Ready\r\n".to_vec());
        let mut reader = BufReader::new(&mut client);
        let (code, response) = read_multiline_status(&mut reader, "TEST", 100)
            .await
            .expect("read_multiline_status should succeed");
        assert_eq!(code, 220);
        assert!(response.contains("First line"));
        assert!(response.contains("220 Ready"));
    }

    #[tokio::test]
    async fn test_read_multiline_status_single_line() {
        let mut client = response_client(128, b"220 Ready\r\n".to_vec());
        let mut reader = BufReader::new(&mut client);
        let (code, response) = read_multiline_status(&mut reader, "TEST", 100)
            .await
            .expect("read_multiline_status should succeed");
        assert_eq!(code, 220);
        assert!(response.contains("Ready"));
    }

    #[tokio::test]
    async fn test_read_multiline_status_accepts_bare_final_line() {
        let mut client = response_client(128, b"220\r\n".to_vec());
        let mut reader = BufReader::new(&mut client);
        let (code, response) = read_multiline_status(&mut reader, "TEST", 100)
            .await
            .expect("bare final line should succeed");
        assert_eq!(code, 220);
        assert_eq!(response, "220\r\n");
    }

    #[tokio::test]
    async fn test_read_multiline_status_rejects_missing_final_line() {
        let mut client = response_client(128, b"220-First line\r\n220-Second line\r\n".to_vec());
        let mut reader = BufReader::new(&mut client);
        let err = read_multiline_status(&mut reader, "TEST", 2)
            .await
            .expect_err("unterminated multi-line response should fail");
        assert!(format!("{err}").contains("without a final line"));
    }

    #[tokio::test]
    async fn test_read_multiline_status_rejects_changed_status_code() {
        let mut client = response_client(128, b"220-First line\r\n234 Ready\r\n".to_vec());
        let mut reader = BufReader::new(&mut client);
        let err = read_multiline_status(&mut reader, "TEST", 100)
            .await
            .expect_err("changed status code should fail");

        assert!(format!("{err}").contains("status code changed from 220 to 234"));
    }

    #[test]
    fn test_ensure_nothing_pipelined_reports_buffered_bytes() {
        ensure_nothing_pipelined("TEST", b"").expect("nothing buffered is fine");
        let err = ensure_nothing_pipelined("TEST", b"250 injected\r\n\x1b[2J")
            .expect_err("buffered bytes must fail")
            .to_string();
        assert!(err.contains("18 unexpected byte(s)"), "{err}");
        assert!(err.contains("250 injected\\r\\n\\u{1b}[2J"), "{err}");
        assert!(!err.contains(['\r', '\n', '\x1b']), "{err:?}");
    }
}
