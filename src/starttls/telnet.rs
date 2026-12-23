// Telnet STARTTLS Negotiator
// START_TLS option: draft-altman-telnet-starttls-02

use super::protocols::{StarttlsNegotiator, StarttlsProtocol};
use crate::Result;
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const IAC: u8 = 0xFF;
const WILL: u8 = 0xFB;
const WONT: u8 = 0xFC;
const DO: u8 = 0xFD;
const DONT: u8 = 0xFE;
const SB: u8 = 0xFA;
const SE: u8 = 0xF0;
const START_TLS: u8 = 0x2E;
const FOLLOWS: u8 = 0x01;
/// `IAC SB START_TLS FOLLOWS IAC SE`.
const FOLLOWS_SUBNEGOTIATION: [u8; 6] = [IAC, SB, START_TLS, FOLLOWS, IAC, SE];
/// Longest subnegotiation payload kept; longer ones are drained, not stored.
const MAX_SUBNEGOTIATION_LEN: usize = 64;
/// Most IAC commands scanned for the START_TLS verdict.
const MAX_COMMANDS: usize = 256;
/// Most plain data bytes (a login banner, an escaped IAC IAC) skipped while
/// waiting for the verdict; data is bounded on its own so a long banner never
/// uses up the command budget.
const MAX_DATA_BYTES: usize = 64 * 1024;

fn telnet_starttls_error(reason: String) -> crate::error::TlsError {
    crate::error::TlsError::StarttlsError {
        protocol: "Telnet".to_string(),
        details: format!("STARTTLS negotiation failed: {reason}"),
    }
}

/// Read a subnegotiation body after `IAC SB` up to and including `IAC SE`,
/// returning the unescaped payload (truncated to `MAX_SUBNEGOTIATION_LEN`).
async fn read_subnegotiation(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut payload = Vec::new();
    loop {
        let byte = stream.read_u8().await?;
        if byte == IAC {
            match stream.read_u8().await? {
                SE => return Ok(payload),
                // IAC IAC is an escaped 0xFF data byte inside the payload.
                escaped => push_bounded(&mut payload, escaped),
            }
        } else {
            push_bounded(&mut payload, byte);
        }
    }
}

fn push_bounded(payload: &mut Vec<u8>, byte: u8) {
    if payload.len() < MAX_SUBNEGOTIATION_LEN {
        payload.push(byte);
    }
}

/// Telnet STARTTLS negotiator
#[derive(Default)]
pub struct TelnetNegotiator;

impl TelnetNegotiator {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StarttlsNegotiator for TelnetNegotiator {
    async fn negotiate_starttls(&self, stream: &mut TcpStream) -> Result<()> {
        // Telnet option negotiation (RFC 854) with the START_TLS option of
        // draft-altman-telnet-starttls: after the server's DO START_TLS both
        // sides exchange `IAC SB START_TLS FOLLOWS IAC SE`, and the ClientHello
        // may only be sent once the server's FOLLOWS has arrived. Starting TLS
        // straight after DO makes the server read the ClientHello as telnet data.
        // Send IAC WILL START_TLS.
        stream.write_all(&[IAC, WILL, START_TLS]).await?;
        stream.flush().await?;

        // Telnet servers routinely interleave other option negotiations (ECHO,
        // SGA, NAWS, ...) before answering ours, so scan IAC commands until we
        // see the verdict for the START_TLS option specifically.
        // Commands and data are bounded separately so a misbehaving server
        // cannot make us loop forever (read timeouts are enforced by the caller).
        let mut sent_follows = false;
        let mut commands = 0;
        let mut data_bytes = 0;
        while commands < MAX_COMMANDS {
            if stream.read_u8().await? != IAC {
                // Data byte outside an IAC command — skip it.
                data_bytes += 1;
                if data_bytes > MAX_DATA_BYTES {
                    return Err(telnet_starttls_error(format!(
                        "server sent more than {MAX_DATA_BYTES} data bytes without a START_TLS verdict"
                    )));
                }
                continue;
            }
            commands += 1;
            match stream.read_u8().await? {
                command @ (WILL | WONT | DO | DONT) => {
                    let option = stream.read_u8().await?;
                    if option != START_TLS || sent_follows {
                        // Negotiation for an unrelated option (or a repeated
                        // START_TLS answer) — skip it.
                        continue;
                    }
                    if command != DO {
                        return Err(telnet_starttls_error(
                            "server refused the option".to_string(),
                        ));
                    }
                    tracing::debug!(event = "starttls.telnet.follows_sent", "sending FOLLOWS");
                    stream.write_all(&FOLLOWS_SUBNEGOTIATION).await?;
                    stream.flush().await?;
                    sent_follows = true;
                }
                SB => {
                    // Subnegotiation: read until the terminating IAC SE.
                    let payload = read_subnegotiation(stream).await?;
                    if sent_follows && payload == [START_TLS, FOLLOWS] {
                        return Ok(());
                    }
                }
                // IAC IAC is an escaped data byte; any other command (GA, NOP,
                // AYT, ...) is a 2-byte sequence with no option — skip either.
                _ => {}
            }
        }

        let stage = if sent_follows {
            "server never sent START_TLS FOLLOWS"
        } else {
            "no verdict within option-negotiation limit"
        };
        Err(telnet_starttls_error(stage.to_string()))
    }

    fn protocol(&self) -> StarttlsProtocol {
        StarttlsProtocol::Telnet
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn test_telnet_negotiator_creation() {
        let negotiator = TelnetNegotiator::new();
        assert_eq!(negotiator.protocol(), StarttlsProtocol::Telnet);
    }

    #[test]
    fn test_telnet_negotiator_default() {
        let negotiator = TelnetNegotiator;
        assert_eq!(negotiator.protocol(), StarttlsProtocol::Telnet);
    }

    /// Run the negotiator against a fake server that reads our WILL, sends
    /// `first`, and (when `expect_follows`) reads our FOLLOWS before sending `after`.
    async fn negotiate_against(first: Vec<u8>, expect_follows: bool, after: Vec<u8>) -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 3];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, [IAC, WILL, START_TLS]);
            stream.write_all(&first).await.unwrap();
            if expect_follows {
                let mut follows = [0u8; 6];
                stream.read_exact(&mut follows).await.unwrap();
                assert_eq!(follows, FOLLOWS_SUBNEGOTIATION);
            }
            stream.write_all(&after).await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let result = TelnetNegotiator::new()
            .negotiate_starttls(&mut client)
            .await;
        server.await.unwrap();
        result
    }

    #[tokio::test]
    async fn test_telnet_negotiate_starttls_success() {
        // draft-altman-telnet-starttls 7.1: DO, client FOLLOWS, server FOLLOWS.
        negotiate_against(
            vec![IAC, DO, START_TLS],
            true,
            FOLLOWS_SUBNEGOTIATION.to_vec(),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_telnet_do_without_server_follows_is_not_success() {
        // Regression: TLS used to start right after DO START_TLS, before the
        // FOLLOWS exchange, so the server read the ClientHello as telnet data.
        let err = negotiate_against(vec![IAC, DO, START_TLS], true, Vec::new())
            .await
            .unwrap_err();
        assert!(!format!("{err}").is_empty());
    }

    #[tokio::test]
    async fn test_telnet_follows_exchange_skips_other_subnegotiations_and_repeats() {
        let mut after = vec![IAC, DO, START_TLS]; // repeated answer is ignored
        after.extend_from_slice(&[IAC, SB, 0x18, IAC, IAC, 0x00, IAC, SE]);
        after.extend_from_slice(&[IAC, SB, START_TLS]);
        after.extend_from_slice(&[0x02; MAX_SUBNEGOTIATION_LEN + 4]); // over the cap
        after.extend_from_slice(&[IAC, SE]);
        after.extend_from_slice(&FOLLOWS_SUBNEGOTIATION);
        negotiate_against(vec![IAC, DO, START_TLS], true, after)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_telnet_server_follows_before_do_is_ignored() {
        // A FOLLOWS that arrives before the server agreed (and before ours was
        // sent) must not start TLS.
        let mut first = FOLLOWS_SUBNEGOTIATION.to_vec();
        first.extend_from_slice(&[IAC, DONT, START_TLS]);
        let err = negotiate_against(first, false, Vec::new())
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("server refused the option"));
    }

    #[tokio::test]
    async fn test_telnet_missing_server_follows_hits_command_limit() {
        let after = [IAC, 0xF1].repeat(300); // IAC NOP flood
        let err = negotiate_against(vec![IAC, DO, START_TLS], true, after)
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("server never sent START_TLS FOLLOWS"));
    }

    #[tokio::test]
    async fn test_telnet_no_verdict_hits_command_limit() {
        let first = [IAC, 0xF1].repeat(MAX_COMMANDS + 1); // IAC NOP flood
        let err = negotiate_against(first, false, Vec::new())
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("no verdict within option-negotiation limit"));
    }

    #[tokio::test]
    async fn test_telnet_long_banner_does_not_use_up_the_command_limit() {
        // Regression: every banner byte used to count as a command, so a
        // banner longer than the limit ended negotiation before DO arrived.
        let mut first = b"login banner ".repeat(100);
        first.extend_from_slice(&[IAC, DO, START_TLS]);
        negotiate_against(first, true, FOLLOWS_SUBNEGOTIATION.to_vec())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_telnet_endless_data_hits_the_data_limit() {
        let first = vec![b'x'; MAX_DATA_BYTES + 1];
        let err = negotiate_against(first, false, Vec::new())
            .await
            .unwrap_err();
        assert!(
            format!("{err}").contains("more than 65536 data bytes without a START_TLS verdict"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn test_telnet_negotiate_starttls_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 3];
            stream.read_exact(&mut buf).await.unwrap();
            stream.write_all(&[0xFF, 0xFE, 0x2E]).await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let negotiator = TelnetNegotiator::new();
        let err = negotiator
            .negotiate_starttls(&mut client)
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("STARTTLS negotiation failed"));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_telnet_negotiate_starttls_succeeds_after_interleaved_options() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 3];
            stream.read_exact(&mut buf).await.unwrap();
            // Server negotiates unrelated options (DO ECHO, WILL SGA) and a
            // subnegotiation before answering START_TLS. A correct client must
            // skip these and still detect the DO START_TLS verdict.
            stream
                .write_all(&[
                    0xFF, 0xFD, 0x01, // IAC DO ECHO
                    0xFF, 0xFB, 0x03, // IAC WILL SGA
                    0xFF, 0xFA, 0x18, 0x00, 0xFF, 0xF0, // IAC SB TERMINAL-TYPE ... IAC SE
                    0xFF, 0xFD, 0x2E, // IAC DO START_TLS
                ])
                .await
                .unwrap();
            let mut follows = [0u8; 6];
            stream.read_exact(&mut follows).await.unwrap();
            stream.write_all(&FOLLOWS_SUBNEGOTIATION).await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let negotiator = TelnetNegotiator::new();
        negotiator.negotiate_starttls(&mut client).await.unwrap();

        server.await.unwrap();
    }
}
