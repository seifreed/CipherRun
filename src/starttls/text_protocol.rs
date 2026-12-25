// Shared STARTTLS negotiation template for text-based protocols.
//
// Protocols like IMAP, POP3, SMTP, LMTP, FTP, NNTP, and Sieve all follow
// the same 5-step negotiation pattern with protocol-specific configuration.
// This module provides a data-driven template that eliminates code duplication.

use super::protocols::StarttlsProtocol;
use super::response;
use crate::Result;
use crate::error::TlsError;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

const MAX_CAPABILITY_LINES: usize = 100;

/// Configuration for a text-based STARTTLS negotiation.
pub struct TextProtocolConfig {
    pub protocol_name: &'static str,
    pub protocol: StarttlsProtocol,
    pub greeting: GreetingStyle,
    pub capability: Option<CapabilityConfig>,
    pub starttls_command: &'static [u8],
    pub success: SuccessCheck,
}

/// How to detect the server greeting.
pub enum GreetingStyle {
    /// Match by string prefix (e.g., IMAP: "* OK", POP3: "+OK").
    Prefix(&'static str),
    /// Match by 3-digit status code using `read_status_line` (e.g., SMTP: 220).
    StatusCode(u16),
    /// Match any of several status codes (e.g., NNTP: 200 or 201).
    StatusCodes(&'static [u16]),
    /// Read greeting as multi-line status response (e.g., FTP: 220).
    MultilineStatus(u16),
    /// No greeting — server sends capabilities immediately (e.g., Sieve).
    None,
}

/// Configuration for the capability-check step.
pub struct CapabilityConfig {
    pub command: CapabilityCommand,
    pub starttls_marker: &'static str,
    pub response_style: CapabilityResponseStyle,
}

/// How to send the capability query command.
pub enum CapabilityCommand {
    /// Fixed command bytes (e.g., IMAP: b"a001 CAPABILITY\r\n").
    Static(&'static [u8]),
    /// Command that requires hostname interpolation (e.g., SMTP: "EHLO {}\r\n").
    WithHostname(&'static str),
    /// No command — server sends capabilities on connect (e.g., Sieve).
    None,
}

/// How to parse the capability response.
pub enum CapabilityResponseStyle {
    /// Tagged response (IMAP): read lines until `ok_prefix`, error on `error_prefixes`.
    UntilTagged {
        ok_prefix: &'static str,
        error_prefixes: &'static [&'static str],
    },
    /// Dot-terminated (POP3, NNTP): optionally validate a first-line prefix or status.
    DotTerminated {
        first_line_prefix: Option<&'static str>,
        first_line_status: Option<u16>,
    },
    /// Multi-line status code (SMTP/LMTP: 250-/250).
    MultiLineStatus { code: u16 },
    /// Read lines until a prefix match (Sieve: until "OK"); a line starting
    /// with one of `error_prefixes` (Sieve "NO"/"BYE") is a refusal.
    UntilPrefix {
        ok_prefix: &'static str,
        error_prefixes: &'static [&'static str],
    },
}

/// How to validate the STARTTLS response.
pub enum SuccessCheck {
    /// Success if response line starts with prefix (e.g., IMAP: "a002 OK").
    Prefix(&'static str),
    /// Success if status code matches (e.g., SMTP: 220, FTP: 234).
    StatusCode(u16),
}

/// Execute the STARTTLS negotiation using the given protocol configuration.
///
/// The `hostname` parameter is only used when `CapabilityCommand::WithHostname`
/// is configured (SMTP/LMTP EHLO/LHLO). Pass `""` for stateless negotiators.
pub async fn negotiate(
    config: &TextProtocolConfig,
    hostname: &str,
    stream: &mut TcpStream,
) -> Result<()> {
    let mut reader = BufReader::new(stream);

    // Step 1: Read server greeting
    read_greeting(config, &mut reader).await?;

    // Step 2-3: Send capability command and check for STARTTLS support
    check_capability(config, hostname, &mut reader).await?;

    // Step 4: Send STARTTLS command
    reader.get_mut().write_all(config.starttls_command).await?;
    reader.get_mut().flush().await?;

    // Step 5: Validate STARTTLS response
    validate_success(config, &mut reader).await?;

    // Step 6: Nothing may follow the reply before the TLS handshake.
    response::ensure_nothing_pipelined(config.protocol_name, reader.buffer())
}

async fn read_greeting(
    config: &TextProtocolConfig,
    reader: &mut BufReader<&mut TcpStream>,
) -> Result<()> {
    match &config.greeting {
        GreetingStyle::Prefix(prefix) => {
            let line = response::read_line(reader).await?;
            if !line_starts_with_delimited_prefix(&line, prefix) {
                return Err(TlsError::StarttlsError {
                    protocol: config.protocol_name.to_string(),
                    details: format!("Greeting failed: {}", response::reply_for_display(&line)),
                });
            }
        }
        // A refused greeting ("554 ... blocked using zen.spamhaus.org", "421
        // too many connections") says why: quote it.
        GreetingStyle::StatusCode(expected) => {
            let (code, line) = response::read_status_line(reader, config.protocol_name).await?;
            if code != *expected {
                return Err(TlsError::UnexpectedResponse {
                    details: format!(
                        "{} greeting failed: expected {}, got {}",
                        config.protocol_name,
                        expected,
                        response::reply_for_display(&line)
                    ),
                });
            }
        }
        GreetingStyle::StatusCodes(expected) => {
            let (code, line) = response::read_status_line(reader, config.protocol_name).await?;
            if !expected.contains(&code) {
                return Err(TlsError::UnexpectedResponse {
                    details: format!(
                        "{} greeting failed: expected one of {:?}, got {}",
                        config.protocol_name,
                        expected,
                        response::reply_for_display(&line)
                    ),
                });
            }
        }
        GreetingStyle::MultilineStatus(expected) => {
            let (code, reply) =
                response::read_multiline_status(reader, config.protocol_name, 100).await?;
            if code != *expected {
                return Err(TlsError::UnexpectedResponse {
                    details: format!(
                        "{} greeting failed: expected {}, got {}",
                        config.protocol_name,
                        expected,
                        response::reply_for_display(&reply)
                    ),
                });
            }
        }
        GreetingStyle::None => {}
    }
    Ok(())
}

async fn check_capability(
    config: &TextProtocolConfig,
    hostname: &str,
    reader: &mut BufReader<&mut TcpStream>,
) -> Result<()> {
    let cap_config = match &config.capability {
        Some(c) => c,
        // Sieve: no command, caps come on connect — check via UntilPrefix in greeting
        // FTP: no capability check, go straight to STARTTLS
        None => return Ok(()),
    };

    // Send capability command (if any — Sieve sends caps on connect)
    match &cap_config.command {
        CapabilityCommand::Static(cmd) => {
            reader.get_mut().write_all(cmd).await?;
            reader.get_mut().flush().await?;
        }
        CapabilityCommand::WithHostname(template) => {
            let cmd = hostname_command(template, hostname)?;
            reader.get_mut().write_all(cmd.as_bytes()).await?;
            reader.get_mut().flush().await?;
        }
        CapabilityCommand::None => {}
    }

    // Read capability response and check for STARTTLS marker
    let supported = match &cap_config.response_style {
        CapabilityResponseStyle::UntilTagged {
            ok_prefix,
            error_prefixes,
        } => {
            read_tagged_capabilities(reader, config, cap_config, ok_prefix, error_prefixes).await?
        }
        CapabilityResponseStyle::DotTerminated {
            first_line_prefix,
            first_line_status,
        } => {
            read_dot_terminated_capabilities(
                reader,
                config,
                cap_config,
                *first_line_prefix,
                *first_line_status,
            )
            .await?
        }
        CapabilityResponseStyle::MultiLineStatus { code } => {
            read_multiline_capabilities(reader, config, cap_config, *code).await?
        }
        CapabilityResponseStyle::UntilPrefix {
            ok_prefix,
            error_prefixes,
        } => {
            read_until_prefix_capabilities(reader, config, cap_config, ok_prefix, error_prefixes)
                .await?
        }
    };

    if !supported {
        return Err(TlsError::StarttlsError {
            protocol: config.protocol_name.to_string(),
            details: "Server does not support STARTTLS".to_string(),
        });
    }

    Ok(())
}

async fn read_tagged_capabilities(
    reader: &mut BufReader<&mut TcpStream>,
    config: &TextProtocolConfig,
    cap: &CapabilityConfig,
    ok_prefix: &str,
    error_prefixes: &[&str],
) -> Result<bool> {
    let mut supported = false;
    for _ in 0..MAX_CAPABILITY_LINES {
        let line = response::read_line(reader).await?;
        if has_capability_token(&line, cap.starttls_marker) {
            supported = true;
        }
        if line_starts_with_delimited_prefix(&line, ok_prefix) {
            return Ok(supported);
        }
        if error_prefixes
            .iter()
            .any(|p| line_starts_with_delimited_prefix(&line, p))
        {
            return Err(TlsError::StarttlsError {
                protocol: config.protocol_name.to_string(),
                details: format!(
                    "Capability command failed: {}",
                    response::reply_for_display(&line)
                ),
            });
        }
    }
    Err(capability_line_limit_error(config))
}

async fn read_dot_terminated_capabilities(
    reader: &mut BufReader<&mut TcpStream>,
    config: &TextProtocolConfig,
    cap: &CapabilityConfig,
    first_line_prefix: Option<&str>,
    first_line_status: Option<u16>,
) -> Result<bool> {
    // Validate first line if required
    if let Some(prefix) = first_line_prefix {
        let line = response::read_line(reader).await?;
        if !line_starts_with_delimited_prefix(&line, prefix) {
            return Err(TlsError::StarttlsError {
                protocol: config.protocol_name.to_string(),
                details: format!(
                    "Capability command failed: {}",
                    response::reply_for_display(&line)
                ),
            });
        }
    } else if let Some(expected_code) = first_line_status {
        let (code, line) = response::read_status_line(reader, config.protocol_name).await?;
        if code != expected_code {
            return Err(TlsError::UnexpectedResponse {
                details: format!(
                    "Capability response failed: expected {}, got {}",
                    expected_code,
                    response::reply_for_display(&line)
                ),
            });
        }
    }

    let mut supported = false;
    for _ in 0..MAX_CAPABILITY_LINES {
        let line = response::read_line(reader).await?;
        let trimmed = line.trim();
        if trimmed == "." {
            return Ok(supported);
        }
        if has_capability_token(trimmed, cap.starttls_marker) {
            supported = true;
        }
    }
    Err(capability_line_limit_error(config))
}

async fn read_multiline_capabilities(
    reader: &mut BufReader<&mut TcpStream>,
    config: &TextProtocolConfig,
    cap: &CapabilityConfig,
    expected_code: u16,
) -> Result<bool> {
    let mut supported = false;
    for _ in 0..MAX_CAPABILITY_LINES {
        let (code, line) = response::read_status_line(reader, config.protocol_name).await?;
        if code != expected_code {
            return Err(TlsError::UnexpectedResponse {
                details: format!(
                    "{} capability failed: expected {}, got {}",
                    config.protocol_name,
                    expected_code,
                    response::reply_for_display(&line)
                ),
            });
        }
        if has_capability_token(&line, cap.starttls_marker) {
            supported = true;
        }
        // Last line: "NNN text" or a bare "NNN" (RFC 5321 section 4.2:
        // `Reply-code [ SP textstring ] CRLF`), not "NNN-". Compare the 4th
        // byte directly so a multi-byte char there cannot panic the slice.
        if matches!(line.as_bytes().get(3), Some(b' ' | b'\r' | b'\n')) {
            return Ok(supported);
        }
    }
    Err(capability_line_limit_error(config))
}

async fn read_until_prefix_capabilities(
    reader: &mut BufReader<&mut TcpStream>,
    config: &TextProtocolConfig,
    cap: &CapabilityConfig,
    prefix: &str,
    error_prefixes: &[&str],
) -> Result<bool> {
    let mut supported = false;
    for _ in 0..MAX_CAPABILITY_LINES {
        let line = response::read_line(reader).await?;
        if line_starts_with_delimited_prefix(&line, prefix) {
            return Ok(supported);
        }
        // A refusal instead of the capability list (RFC 5804 section 1.3:
        // `BYE "Too many connections"`): report it instead of waiting for
        // an OK that never comes.
        if error_prefixes
            .iter()
            .any(|p| line_starts_with_delimited_prefix(&line, p))
        {
            return Err(TlsError::StarttlsError {
                protocol: config.protocol_name.to_string(),
                details: format!(
                    "Server refused the connection: {}",
                    response::reply_for_display(&line)
                ),
            });
        }
        if has_capability_token(&line, cap.starttls_marker) {
            supported = true;
        }
    }
    Err(capability_line_limit_error(config))
}

fn capability_line_limit_error(config: &TextProtocolConfig) -> TlsError {
    TlsError::StarttlsError {
        protocol: config.protocol_name.to_string(),
        details: format!(
            "Capability response exceeded {} lines without terminator",
            MAX_CAPABILITY_LINES
        ),
    }
}

fn hostname_command(template: &str, hostname: &str) -> Result<String> {
    if hostname.is_empty() || hostname.chars().any(char::is_whitespace) {
        return Err(TlsError::InvalidInput {
            message: "STARTTLS hostname contains invalid whitespace".to_string(),
        });
    }
    Ok(template.replace("{}", &ehlo_domain(hostname)))
}

/// The EHLO/LHLO argument for `hostname` (RFC 5321 section 4.1.3).
///
/// An IP address is only valid there as an address literal (`[192.0.2.1]`,
/// `[IPv6:2001:db8::1]`): MTAs such as Exim reject a bare IPv6 address with
/// "501 Syntactically invalid EHLO argument(s)", which made scans of a mail
/// server by its IPv6 address fail before STARTTLS.
fn ehlo_domain(hostname: &str) -> String {
    match hostname.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => format!("[{ip}]"),
        Ok(std::net::IpAddr::V6(ip)) => format!("[IPv6:{ip}]"),
        Err(_) => hostname.to_string(),
    }
}

fn has_capability_token(line: &str, marker: &str) -> bool {
    let marker = marker.trim();
    line.split_whitespace().any(|token| {
        let token = strip_status_prefix(token);
        let token = token.trim_matches(|c: char| {
            matches!(c, '"' | '\'' | ':' | ';' | ',' | '(' | ')' | '[' | ']')
        });
        token.eq_ignore_ascii_case(marker)
    })
}

fn strip_status_prefix(token: &str) -> &str {
    let bytes = token.as_bytes();
    if bytes.len() > 4
        && bytes
            .get(..3)
            .is_some_and(|prefix| prefix.iter().all(u8::is_ascii_digit))
        && matches!(bytes.get(3), Some(b'-' | b' '))
    {
        token.get(4..).unwrap_or(token)
    } else {
        token
    }
}

fn line_starts_with_delimited_prefix(line: &str, prefix: &str) -> bool {
    line.starts_with(prefix)
        && line
            .as_bytes()
            .get(prefix.len())
            .is_none_or(u8::is_ascii_whitespace)
}

async fn validate_success(
    config: &TextProtocolConfig,
    reader: &mut BufReader<&mut TcpStream>,
) -> Result<()> {
    match &config.success {
        SuccessCheck::Prefix(prefix) => {
            let line = response::read_line(reader).await?;
            if !line_starts_with_delimited_prefix(&line, prefix) {
                return Err(TlsError::StarttlsError {
                    protocol: config.protocol_name.to_string(),
                    details: format!("STARTTLS failed: {}", response::reply_for_display(&line)),
                });
            }
        }
        SuccessCheck::StatusCode(expected) => {
            // RFC 5321 section 4.2.1 and RFC 959 section 4.2 allow a multiline
            // reply ("220-..." up to "220 ..."): read all of it so no
            // continuation line is left for the TLS handshake.
            let (code, response) =
                response::read_multiline_status(reader, config.protocol_name, MAX_CAPABILITY_LINES)
                    .await?;
            if code != *expected {
                return Err(TlsError::StarttlsError {
                    protocol: config.protocol_name.to_string(),
                    details: format!(
                        "Expected {}, got {}: {}",
                        expected,
                        code,
                        response::reply_for_display(&response)
                    ),
                });
            }
        }
    }
    Ok(())
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    #[test]
    fn capability_token_matching_avoids_substring_false_positives() {
        assert!(has_capability_token("250-STARTTLS", "STARTTLS"));
        assert!(has_capability_token(
            "* CAPABILITY IMAP4rev1 starttls",
            "STARTTLS"
        ));
        assert!(has_capability_token("\"STARTTLS\"", "STARTTLS"));
        assert!(!has_capability_token("250-NOSTARTTLS", "STARTTLS"));
        assert!(!has_capability_token("XSTARTTLS", "STARTTLS"));
    }

    #[test]
    fn delimited_prefix_matching_rejects_longer_status_words() {
        assert!(line_starts_with_delimited_prefix("+OK ready\r\n", "+OK"));
        assert!(line_starts_with_delimited_prefix(
            "a002 OK done\r\n",
            "a002 OK"
        ));
        assert!(line_starts_with_delimited_prefix("OK\r\n", "OK"));
        assert!(!line_starts_with_delimited_prefix("+OKAY ready\r\n", "+OK"));
        assert!(!line_starts_with_delimited_prefix(
            "a002 OKAY done\r\n",
            "a002 OK"
        ));
        assert!(!line_starts_with_delimited_prefix("OKAY\r\n", "OK"));
    }

    #[tokio::test]
    async fn dot_terminated_capabilities_allow_omitted_initial_validation() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("listener should have addr");

        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("test client should connect");
            stream
                .write_all(b"STLS\r\n.\r\n")
                .await
                .expect("test server should write dot-terminated capabilities");
        });

        let mut stream = TcpStream::connect(addr)
            .await
            .expect("test client should connect");
        let mut reader = BufReader::new(&mut stream);
        let config = TextProtocolConfig {
            protocol_name: "POP3",
            protocol: StarttlsProtocol::POP3,
            greeting: GreetingStyle::None,
            capability: None,
            starttls_command: b"STLS\r\n",
            success: SuccessCheck::Prefix("+OK"),
        };
        let capability = CapabilityConfig {
            command: CapabilityCommand::None,
            starttls_marker: "STLS",
            response_style: CapabilityResponseStyle::DotTerminated {
                first_line_prefix: None,
                first_line_status: None,
            },
        };

        let supported =
            read_dot_terminated_capabilities(&mut reader, &config, &capability, None, None)
                .await
                .expect("capabilities should be accepted without an initial status line");

        assert!(supported);
    }

    #[test]
    fn hostname_command_sends_ip_addresses_as_address_literals() {
        assert_eq!(
            hostname_command("EHLO {}\r\n", "2001:db8::1").expect("IPv6 literal"),
            "EHLO [IPv6:2001:db8::1]\r\n"
        );
        assert_eq!(
            hostname_command("LHLO {}\r\n", "192.0.2.1").expect("IPv4 literal"),
            "LHLO [192.0.2.1]\r\n"
        );
        assert_eq!(
            hostname_command("EHLO {}\r\n", "mail.example").expect("domain"),
            "EHLO mail.example\r\n"
        );
    }

    #[test]
    fn hostname_command_rejects_command_injection_whitespace() {
        let err = hostname_command("EHLO {}\r\n", "good.example\r\nSTARTTLS")
            .expect_err("CRLF in EHLO hostname should fail");
        assert!(err.to_string().contains("invalid whitespace"));

        assert_eq!(
            hostname_command("EHLO {}\r\n", "good.example").expect("valid hostname"),
            "EHLO good.example\r\n"
        );
    }

    #[tokio::test]
    async fn tagged_capability_response_is_bounded() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("listener should have addr");

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                stream
                    .write_all(b"* OK ready\r\n")
                    .await
                    .expect("test server should write greeting");

                let mut reader = BufReader::new(&mut stream);
                let mut command = String::new();
                reader
                    .read_line(&mut command)
                    .await
                    .expect("test server should read capability command");

                for _ in 0..=MAX_CAPABILITY_LINES {
                    reader
                        .get_mut()
                        .write_all(b"* CAPABILITY IMAP4rev1 STARTTLS\r\n")
                        .await
                        .expect("test server should write capability line");
                }
            }
        });

        let config = TextProtocolConfig {
            protocol_name: "IMAP",
            protocol: StarttlsProtocol::IMAP,
            greeting: GreetingStyle::Prefix("* OK"),
            capability: Some(CapabilityConfig {
                command: CapabilityCommand::Static(b"a001 CAPABILITY\r\n"),
                starttls_marker: "STARTTLS",
                response_style: CapabilityResponseStyle::UntilTagged {
                    ok_prefix: "a001 OK",
                    error_prefixes: &["a001 BAD", "a001 NO"],
                },
            }),
            starttls_command: b"a002 STARTTLS\r\n",
            success: SuccessCheck::Prefix("a002 OK"),
        };

        let mut stream = TcpStream::connect(addr)
            .await
            .expect("test client should connect");
        let err = negotiate(&config, "localhost", &mut stream)
            .await
            .expect_err("unterminated capabilities should fail");

        assert!(format!("{err}").contains("exceeded"));
    }

    async fn negotiate_response(config: &TextProtocolConfig, response: &[u8]) -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("listener should have addr");
        let response = response.to_vec();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                stream
                    .write_all(&response)
                    .await
                    .expect("test server should write response");
                crate::utils::test_support::finish_reply(&mut stream).await;
            }
        });
        let mut stream = TcpStream::connect(addr)
            .await
            .expect("test client should connect");
        negotiate(config, "localhost", &mut stream).await
    }

    #[tokio::test]
    async fn negotiation_rejects_invalid_greetings_capabilities_and_starttls_responses() {
        let cases = [
            (
                TextProtocolConfig {
                    protocol_name: "SMTP",
                    protocol: StarttlsProtocol::SMTP,
                    greeting: GreetingStyle::StatusCode(220),
                    capability: None,
                    starttls_command: b"STARTTLS\r\n",
                    success: SuccessCheck::StatusCode(220),
                },
                &b"554 unavailable\r\n"[..],
            ),
            (
                TextProtocolConfig {
                    protocol_name: "NNTP",
                    protocol: StarttlsProtocol::NNTP,
                    greeting: GreetingStyle::StatusCodes(&[200, 201]),
                    capability: None,
                    starttls_command: b"STARTTLS\r\n",
                    success: SuccessCheck::Prefix("382"),
                },
                &b"201 ready\r\n382 go\r\n"[..],
            ),
            (
                TextProtocolConfig {
                    protocol_name: "FTP",
                    protocol: StarttlsProtocol::FTP,
                    greeting: GreetingStyle::MultilineStatus(220),
                    capability: None,
                    starttls_command: b"AUTH TLS\r\n",
                    success: SuccessCheck::StatusCode(234),
                },
                &b"221-closed\r\n221 bye\r\n"[..],
            ),
            (
                TextProtocolConfig {
                    protocol_name: "POP3",
                    protocol: StarttlsProtocol::POP3,
                    greeting: GreetingStyle::Prefix("+OK"),
                    capability: Some(CapabilityConfig {
                        command: CapabilityCommand::Static(b"CAPA\r\n"),
                        starttls_marker: "STLS",
                        response_style: CapabilityResponseStyle::DotTerminated {
                            first_line_prefix: Some("+OK"),
                            first_line_status: None,
                        },
                    }),
                    starttls_command: b"STLS\r\n",
                    success: SuccessCheck::Prefix("+OK"),
                },
                &b"+OK ready\r\n-ERR denied\r\n"[..],
            ),
            (
                TextProtocolConfig {
                    protocol_name: "SMTP",
                    protocol: StarttlsProtocol::SMTP,
                    greeting: GreetingStyle::StatusCode(220),
                    capability: Some(CapabilityConfig {
                        command: CapabilityCommand::WithHostname("EHLO {}\r\n"),
                        starttls_marker: "STARTTLS",
                        response_style: CapabilityResponseStyle::MultiLineStatus { code: 250 },
                    }),
                    starttls_command: b"STARTTLS\r\n",
                    success: SuccessCheck::StatusCode(220),
                },
                &b"220 ready\r\n550 rejected\r\n"[..],
            ),
            (
                TextProtocolConfig {
                    protocol_name: "SIEVE",
                    protocol: StarttlsProtocol::SIEVE,
                    greeting: GreetingStyle::None,
                    capability: Some(CapabilityConfig {
                        command: CapabilityCommand::None,
                        starttls_marker: "STARTTLS",
                        response_style: CapabilityResponseStyle::UntilPrefix {
                            ok_prefix: "OK",
                            error_prefixes: &["NO", "BYE"],
                        },
                    }),
                    starttls_command: b"STARTTLS\r\n",
                    success: SuccessCheck::StatusCode(220),
                },
                &b"IMPLEMENTATION sample\r\nSASL PLAIN\r\nSTARTTLS\r\nOK ready\r\n221 denied\r\n"[..],
            ),
        ];

        for (index, (config, response)) in cases.iter().enumerate() {
            let result = negotiate_response(config, response).await;
            if index == 1 {
                assert!(
                    result.is_ok(),
                    "valid status-code negotiation failed: {result:?}"
                );
            } else {
                assert!(result.is_err(), "invalid response {index} was accepted");
            }
        }
    }

    #[tokio::test]
    async fn ehlo_reply_may_end_with_a_bare_status_code() {
        let config = TextProtocolConfig {
            protocol_name: "SMTP",
            protocol: StarttlsProtocol::SMTP,
            greeting: GreetingStyle::MultilineStatus(220),
            capability: Some(CapabilityConfig {
                command: CapabilityCommand::WithHostname("EHLO {}\r\n"),
                starttls_marker: "STARTTLS",
                response_style: CapabilityResponseStyle::MultiLineStatus { code: 250 },
            }),
            starttls_command: b"STARTTLS\r\n",
            success: SuccessCheck::StatusCode(220),
        };

        for script in [
            b"220 mx\r\n250-mx\r\n250-STARTTLS\r\n250\r\n220 go\r\n".as_slice(),
            b"220 mx\n250-mx\n250-STARTTLS\n250\n220 go\n".as_slice(),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("listener should bind");
            let addr = listener.local_addr().expect("listener should have addr");
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.expect("client should connect");
                stream
                    .write_all(script)
                    .await
                    .expect("script should be sent");
                // Keep the socket open until the client is done, so its
                // EHLO/STARTTLS writes cannot hit a closed peer.
                let mut sink = Vec::new();
                tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut sink)
                    .await
                    .expect("client commands should be readable");
                sink
            });
            let mut stream = TcpStream::connect(addr)
                .await
                .expect("test client should connect");
            negotiate(&config, "mx.example", &mut stream)
                .await
                .expect("a bare final 250 line ends the EHLO reply");
            drop(stream);
            let commands = server.await.expect("server task should finish");
            assert_eq!(commands, b"EHLO mx.example\r\nSTARTTLS\r\n");
        }
    }

    #[tokio::test]
    async fn rejected_greeting_is_quoted_without_line_breaks_or_escape_sequences() {
        let config = TextProtocolConfig {
            protocol_name: "IMAP",
            protocol: StarttlsProtocol::IMAP,
            greeting: GreetingStyle::Prefix("* OK"),
            capability: None,
            starttls_command: b"a002 STARTTLS\r\n",
            success: SuccessCheck::Prefix("a002 OK"),
        };

        let err = negotiate_response(&config, b"* BYE \x1b[31mgo away\r\n")
            .await
            .expect_err("a BYE greeting should fail")
            .to_string();

        assert!(
            err.contains("Greeting failed: * BYE \\u{1b}[31mgo away"),
            "{err}"
        );
        assert!(!err.contains(['\x1b', '\r', '\n']), "{err:?}");
    }

    #[tokio::test]
    async fn refused_greetings_and_capability_replies_quote_the_server_text() {
        let config = |greeting, capability| TextProtocolConfig {
            protocol_name: "SMTP",
            protocol: StarttlsProtocol::SMTP,
            greeting,
            capability,
            starttls_command: b"STARTTLS\r\n",
            success: SuccessCheck::StatusCode(220),
        };
        let ehlo = || {
            Some(CapabilityConfig {
                command: CapabilityCommand::WithHostname("EHLO {}\r\n"),
                starttls_marker: "STARTTLS",
                response_style: CapabilityResponseStyle::MultiLineStatus { code: 250 },
            })
        };
        let dot = || {
            Some(CapabilityConfig {
                command: CapabilityCommand::Static(b"CAPABILITIES\r\n"),
                starttls_marker: "STARTTLS",
                response_style: CapabilityResponseStyle::DotTerminated {
                    first_line_prefix: None,
                    first_line_status: Some(101),
                },
            })
        };
        let cases = [
            (
                config(GreetingStyle::StatusCode(220), None),
                &b"554 5.7.1 client host blocked using zen.spamhaus.org\r\n"[..],
                "got 554 5.7.1 client host blocked using zen.spamhaus.org",
            ),
            (
                config(GreetingStyle::StatusCodes(&[200, 201]), None),
                b"400 service temporarily unavailable\r\n",
                "got 400 service temporarily unavailable",
            ),
            (
                config(GreetingStyle::MultilineStatus(220), None),
                b"421-too many connections\r\n421 try later\r\n",
                "got 421-too many connections\\r\\n421 try later",
            ),
            (
                config(GreetingStyle::None, ehlo()),
                b"550 5.7.1 EHLO rejected\r\n",
                "got 550 5.7.1 EHLO rejected",
            ),
            (
                config(GreetingStyle::None, dot()),
                b"480 authentication required\r\n",
                "got 480 authentication required",
            ),
        ];
        for (config, reply, expected) in cases {
            let err = negotiate_response(&config, reply)
                .await
                .expect_err("a refused reply should fail")
                .to_string();
            assert!(err.contains(expected), "{err}");
        }
        let pop3 = TextProtocolConfig {
            protocol_name: "POP3",
            protocol: StarttlsProtocol::POP3,
            greeting: GreetingStyle::Prefix("+OK"),
            capability: Some(CapabilityConfig {
                command: CapabilityCommand::Static(b"CAPA\r\n"),
                starttls_marker: "STLS",
                response_style: CapabilityResponseStyle::DotTerminated {
                    first_line_prefix: Some("+OK"),
                    first_line_status: None,
                },
            }),
            starttls_command: b"STLS\r\n",
            success: SuccessCheck::Prefix("+OK"),
        };
        let err = negotiate_response(&pop3, b"+OK ready\r\n-ERR [SYS/TEMP] too busy\r\n")
            .await
            .expect_err("a refused CAPA should fail")
            .to_string();
        assert!(
            err.contains("Capability command failed: -ERR [SYS/TEMP] too busy"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn status_code_greeting_rejects_codes_outside_the_allowed_set() {
        let config = TextProtocolConfig {
            protocol_name: "NNTP",
            protocol: StarttlsProtocol::NNTP,
            greeting: GreetingStyle::StatusCodes(&[200, 201]),
            capability: None,
            starttls_command: b"STARTTLS\r\n",
            success: SuccessCheck::StatusCode(382),
        };

        let err = negotiate_response(&config, b"502 unavailable\r\n")
            .await
            .expect_err("unlisted greeting status should fail");

        assert!(err.to_string().contains("expected one of"));
    }

    #[tokio::test]
    async fn capability_modes_reject_errors_and_unterminated_responses() {
        let tagged_config = TextProtocolConfig {
            protocol_name: "IMAP",
            protocol: StarttlsProtocol::IMAP,
            greeting: GreetingStyle::Prefix("* OK"),
            capability: Some(CapabilityConfig {
                command: CapabilityCommand::Static(b"a001 CAPABILITY\r\n"),
                starttls_marker: "STARTTLS",
                response_style: CapabilityResponseStyle::UntilTagged {
                    ok_prefix: "a001 OK",
                    error_prefixes: &["a001 BAD", "a001 NO"],
                },
            }),
            starttls_command: b"a002 STARTTLS\r\n",
            success: SuccessCheck::Prefix("a002 OK"),
        };
        let tagged_error = negotiate_response(&tagged_config, b"* OK ready\r\na001 NO denied\r\n")
            .await
            .expect_err("tagged server rejection should fail");
        assert!(
            tagged_error
                .to_string()
                .contains("Capability command failed: a001 NO denied")
        );

        let dot_config = TextProtocolConfig {
            protocol_name: "POP3",
            protocol: StarttlsProtocol::POP3,
            greeting: GreetingStyle::Prefix("+OK"),
            capability: Some(CapabilityConfig {
                command: CapabilityCommand::Static(b"CAPA\r\n"),
                starttls_marker: "STLS",
                response_style: CapabilityResponseStyle::DotTerminated {
                    first_line_prefix: None,
                    first_line_status: Some(200),
                },
            }),
            starttls_command: b"STLS\r\n",
            success: SuccessCheck::Prefix("+OK"),
        };
        let dot_error = negotiate_response(&dot_config, b"+OK ready\r\n550 rejected\r\n")
            .await
            .expect_err("unexpected capability status should fail");
        assert!(dot_error.to_string().contains("Capability response failed"));

        let multiline_config = TextProtocolConfig {
            protocol_name: "SMTP",
            protocol: StarttlsProtocol::SMTP,
            greeting: GreetingStyle::None,
            capability: Some(CapabilityConfig {
                command: CapabilityCommand::None,
                starttls_marker: "STARTTLS",
                response_style: CapabilityResponseStyle::MultiLineStatus { code: 250 },
            }),
            starttls_command: b"STARTTLS\r\n",
            success: SuccessCheck::StatusCode(220),
        };
        let mut multiline = Vec::new();
        for _ in 0..=MAX_CAPABILITY_LINES {
            multiline.extend_from_slice(b"250-OTHER\r\n");
        }
        let multiline_error = negotiate_response(&multiline_config, &multiline)
            .await
            .expect_err("unterminated multiline capabilities should fail");
        assert!(multiline_error.to_string().contains("exceeded"));

        let until_prefix_config = TextProtocolConfig {
            protocol_name: "SIEVE",
            protocol: StarttlsProtocol::SIEVE,
            greeting: GreetingStyle::None,
            capability: Some(CapabilityConfig {
                command: CapabilityCommand::None,
                starttls_marker: "STARTTLS",
                response_style: CapabilityResponseStyle::UntilPrefix {
                    ok_prefix: "READY",
                    error_prefixes: &[],
                },
            }),
            starttls_command: b"STARTTLS\r\n",
            success: SuccessCheck::StatusCode(220),
        };
        let mut until_prefix = Vec::new();
        for _ in 0..=MAX_CAPABILITY_LINES {
            until_prefix.extend_from_slice(b"CAPABILITY IMAP4rev1\r\n");
        }
        let until_prefix_error = negotiate_response(&until_prefix_config, &until_prefix)
            .await
            .expect_err("unterminated prefix capabilities should fail");
        assert!(until_prefix_error.to_string().contains("exceeded"));

        let sieve_config = TextProtocolConfig {
            protocol_name: "Sieve",
            protocol: StarttlsProtocol::SIEVE,
            greeting: GreetingStyle::None,
            capability: Some(CapabilityConfig {
                command: CapabilityCommand::None,
                starttls_marker: "STARTTLS",
                response_style: CapabilityResponseStyle::UntilPrefix {
                    ok_prefix: "OK",
                    error_prefixes: &["NO", "BYE"],
                },
            }),
            starttls_command: b"STARTTLS\r\n",
            success: SuccessCheck::Prefix("OK"),
        };
        // The server keeps the connection open: the refusal alone must end
        // the negotiation.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream
                .write_all(b"BYE \"Too many connections\"\r\n")
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        });
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let refused = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            negotiate(&sieve_config, "", &mut stream),
        )
        .await
        .expect("a refusal must not wait for more lines")
        .expect_err("BYE must fail the negotiation")
        .to_string();
        assert!(
            refused.contains("refused the connection: BYE \"Too many connections\""),
            "{refused}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn dot_terminated_capabilities_accept_status_and_reject_missing_terminator() {
        let config = TextProtocolConfig {
            protocol_name: "POP3",
            protocol: StarttlsProtocol::POP3,
            greeting: GreetingStyle::None,
            capability: Some(CapabilityConfig {
                command: CapabilityCommand::Static(b"CAPA\r\n"),
                starttls_marker: "STLS",
                response_style: CapabilityResponseStyle::DotTerminated {
                    first_line_prefix: None,
                    first_line_status: Some(200),
                },
            }),
            starttls_command: b"STLS\r\n",
            success: SuccessCheck::StatusCode(220),
        };

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let address = listener.local_addr().expect("listener should have address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("client should connect");
            let mut reader = BufReader::new(&mut stream);
            let mut command = String::new();
            reader
                .read_line(&mut command)
                .await
                .expect("server should read the capability command");
            assert_eq!(command, "CAPA\r\n");
            reader
                .get_mut()
                .write_all(b"200 capabilities\r\nSTLS\r\n.\r\n")
                .await
                .expect("server should send capabilities");
            command.clear();
            reader
                .read_line(&mut command)
                .await
                .expect("server should read STARTTLS command");
            assert_eq!(command, "STLS\r\n");
            reader
                .get_mut()
                .write_all(b"220 ready\r\n")
                .await
                .expect("server should send the success response");
        });
        let mut stream = TcpStream::connect(address)
            .await
            .expect("test client should connect");
        negotiate(&config, "localhost", &mut stream)
            .await
            .expect("valid status-prefixed capability response should negotiate");
        server.await.expect("test server should stop");

        let mut unterminated = b"200 capabilities\r\n".to_vec();
        for _ in 0..=MAX_CAPABILITY_LINES {
            unterminated.extend_from_slice(b"STLS\r\n");
        }
        let err = negotiate_response(&config, &unterminated)
            .await
            .expect_err("missing dot terminator should fail");
        assert!(err.to_string().contains("exceeded"));
    }
}
