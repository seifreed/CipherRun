// RDP Support - X.224 connection negotiation before the TLS handshake
// (MS-RDPBCGR 2.2.1.1 Client X.224 Connection Request, 2.2.1.2 Server X.224
// Connection Confirm).

use crate::starttls::protocols::{StarttlsNegotiator, StarttlsProtocol};
use crate::{Result, tls_bail};
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// `requestedProtocols` / `selectedProtocol` flags (MS-RDPBCGR 2.2.1.1.1).
const PROTOCOL_SSL: u32 = 0x0000_0001;
const PROTOCOL_HYBRID: u32 = 0x0000_0002;
/// RDP negotiation structure types (MS-RDPBCGR 2.2.1.2.1 / 2.2.1.2.2).
const TYPE_RDP_NEG_RSP: u8 = 0x02;
const TYPE_RDP_NEG_FAILURE: u8 = 0x03;
/// TPKT header (4) + X.224 CC fixed part (7) precede the negotiation data.
const X224_CONNECTION_CONFIRM_LEN: usize = 11;
const RDP_NEGOTIATION_DATA_LEN: usize = 8;
/// TLS record content types (RFC 8446 section 5.1): a reply starting with one
/// of these is a TLS server answering the TPKT bytes as a broken record.
const TLS_RECORD_CHANGE_CIPHER_SPEC: u8 = 0x14;
const TLS_RECORD_APPLICATION_DATA: u8 = 0x17;

/// RDP preamble for TLS negotiation
/// This is sent before the TLS handshake to initiate RDP protocol
pub struct RdpPreamble;

impl RdpPreamble {
    /// Negotiate an RDP security protocol that runs over TLS.
    ///
    /// Both TLS-based protocols are offered: `PROTOCOL_SSL` and
    /// `PROTOCOL_HYBRID` (CredSSP/NLA, which starts with the same TLS
    /// handshake). Offering only `PROTOCOL_SSL` makes servers that require
    /// Network Level Authentication — the Windows default — answer with
    /// `HYBRID_REQUIRED_BY_SERVER` and close the connection, so no TLS
    /// handshake could ever be observed on them.
    pub async fn send(stream: &mut TcpStream) -> Result<()> {
        let requested = (PROTOCOL_SSL | PROTOCOL_HYBRID).to_le_bytes();
        let connection_request = [
            0x03,
            0x00, // TPKT Version 3
            0x00,
            0x13, // Length: 19 bytes
            0x0E, // Length of X.224 CR_TPDU
            0xE0, // CR_TPDU code
            0x00,
            0x00, // Destination reference (0)
            0x00,
            0x00, // Source reference (0)
            0x00, // Class and options
            // RDP Negotiation Request (TYPE_RDP_NEG_REQ)
            0x01, // Type: RDP_NEG_REQ
            0x00, // Flags
            0x08,
            0x00, // Length: 8 bytes
            requested[0],
            requested[1],
            requested[2],
            requested[3],
        ];

        stream.write_all(&connection_request).await?;
        stream.flush().await?;

        // Read the fixed TPKT header first, then drain the rest of the declared frame.
        let mut header = [0u8; 4];
        read_confirm_bytes(stream, &mut header).await?;
        if (TLS_RECORD_CHANGE_CIPHER_SPEC..=TLS_RECORD_APPLICATION_DATA).contains(&header[0]) {
            tls_bail!(
                "the server answered the X.224 Connection Request with a TLS record; it is a TLS service, not RDP"
            );
        }
        if header[0] != 0x03 {
            tls_bail!("Invalid RDP response: not a TPKT packet");
        }
        let declared_len = u16::from_be_bytes([header[2], header[3]]) as usize;
        if declared_len < X224_CONNECTION_CONFIRM_LEN {
            tls_bail!("RDP response too short");
        }

        let mut body = vec![0u8; declared_len - header.len()];
        read_confirm_bytes(stream, &mut body).await?;

        let mut response = Vec::with_capacity(declared_len);
        response.extend_from_slice(&header);
        response.extend_from_slice(&body);

        // Check for CC_TPDU (Connection Confirm)
        if response.get(5) != Some(&0xD0) {
            tls_bail!("Invalid RDP response: expected CC_TPDU");
        }

        check_negotiation_response(&response[X224_CONNECTION_CONFIRM_LEN..])
    }

    /// Check if we need to send RDP preamble based on port
    pub fn should_use_rdp(port: u16) -> bool {
        port == 3389 // Default RDP port
    }
}

/// Read part of the Connection Confirm. Only an early end of stream means the
/// response was too short; any other I/O failure (reset, timeout) is reported
/// as itself, with its cause kept.
async fn read_confirm_bytes(stream: &mut TcpStream, buffer: &mut [u8]) -> Result<()> {
    match stream.read_exact(buffer).await {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
            tls_bail!("RDP response too short")
        }
        Err(source) => Err(crate::error::TlsError::IoError { source }),
    }
}

/// Accept the Connection Confirm only when the server selected a TLS-based
/// security protocol; otherwise no TLS handshake follows on this connection.
fn check_negotiation_response(negotiation: &[u8]) -> Result<()> {
    if negotiation.is_empty() {
        tls_bail!(
            "RDP server returned no negotiation response; it only offers Standard RDP Security (no TLS)"
        );
    }
    if negotiation.len() < RDP_NEGOTIATION_DATA_LEN {
        tls_bail!("Truncated RDP negotiation response");
    }
    let value = u32::from_le_bytes([
        negotiation[4],
        negotiation[5],
        negotiation[6],
        negotiation[7],
    ]);
    match negotiation[0] {
        TYPE_RDP_NEG_RSP if matches!(value, PROTOCOL_SSL | PROTOCOL_HYBRID) => Ok(()),
        TYPE_RDP_NEG_RSP => {
            tls_bail!(
                "RDP server selected security protocol {:#x}, which does not use TLS",
                value
            )
        }
        TYPE_RDP_NEG_FAILURE => tls_bail!(
            "RDP server refused TLS security: {} ({:#x})",
            negotiation_failure_name(value),
            value
        ),
        other => tls_bail!("Unexpected RDP negotiation response type {:#04x}", other),
    }
}

fn negotiation_failure_name(code: u32) -> &'static str {
    match code {
        0x1 => "SSL_REQUIRED_BY_SERVER",
        0x2 => "SSL_NOT_ALLOWED_BY_SERVER",
        0x3 => "SSL_CERT_NOT_ON_SERVER",
        0x4 => "INCONSISTENT_FLAGS",
        0x5 => "HYBRID_REQUIRED_BY_SERVER",
        0x6 => "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER",
        _ => "unknown failure code",
    }
}

/// Runs the RDP X.224 negotiation through the STARTTLS plumbing, so every
/// scan phase that upgrades plaintext-first services also reaches the TLS
/// layer of an RDP listener.
#[derive(Default)]
pub struct RdpNegotiator;

#[async_trait]
impl StarttlsNegotiator for RdpNegotiator {
    async fn negotiate_starttls(&self, stream: &mut TcpStream) -> Result<()> {
        RdpPreamble::send(stream).await
    }

    fn protocol(&self) -> StarttlsProtocol {
        StarttlsProtocol::RDP
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn stream_from_rdp_response(
        response: Vec<u8>,
    ) -> (TcpStream, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test assertion should succeed");
        let addr = listener
            .local_addr()
            .expect("test assertion should succeed");

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = vec![0u8; 64];
            let _ = socket.read(&mut buffer).await.unwrap();
            socket.write_all(&response).await.unwrap();
        });

        let stream = TcpStream::connect(addr)
            .await
            .expect("test assertion should succeed");
        (stream, server)
    }

    #[test]
    fn test_rdp_port_detection() {
        assert!(RdpPreamble::should_use_rdp(3389));
        assert!(!RdpPreamble::should_use_rdp(443));
    }

    #[test]
    fn test_rdp_port_detection_other() {
        assert!(!RdpPreamble::should_use_rdp(0));
        assert!(!RdpPreamble::should_use_rdp(3390));
    }

    /// Server X.224 Connection Confirm carrying `negotiation` as its data.
    fn connection_confirm(negotiation: &[u8]) -> Vec<u8> {
        let length = u16::try_from(11 + negotiation.len()).expect("short test frame");
        let mut response = vec![0x03, 0x00];
        response.extend_from_slice(&length.to_be_bytes());
        response.extend_from_slice(&[0x06 + negotiation.len() as u8, 0xD0, 0, 0, 0, 0, 0]);
        response.extend_from_slice(negotiation);
        response
    }

    fn negotiation(kind: u8, value: u32) -> Vec<u8> {
        let mut data = vec![kind, 0x00, 0x08, 0x00];
        data.extend_from_slice(&value.to_le_bytes());
        data
    }

    async fn negotiate_with(response: Vec<u8>) -> Result<()> {
        let (mut stream, server) = stream_from_rdp_response(response).await;
        let result = RdpPreamble::send(&mut stream).await;
        server.await.unwrap();
        result
    }

    #[tokio::test]
    async fn test_rdp_preamble_send() {
        for selected in [PROTOCOL_SSL, PROTOCOL_HYBRID] {
            negotiate_with(connection_confirm(&negotiation(TYPE_RDP_NEG_RSP, selected)))
                .await
                .expect("a TLS-based selected protocol should be accepted");
        }
    }

    #[tokio::test]
    async fn rdp_request_offers_tls_and_nla_security() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 19];
            socket.read_exact(&mut request).await.unwrap();
            socket
                .write_all(&connection_confirm(&negotiation(
                    TYPE_RDP_NEG_RSP,
                    PROTOCOL_HYBRID,
                )))
                .await
                .unwrap();
            request
        });
        let mut stream = TcpStream::connect(addr).await.unwrap();
        RdpPreamble::send(&mut stream)
            .await
            .expect("NLA server selecting CredSSP should still lead to TLS");

        let request = server.await.unwrap();
        assert_eq!(request[11], 0x01, "RDP_NEG_REQ type");
        assert_eq!(
            u32::from_le_bytes([request[15], request[16], request[17], request[18]]),
            PROTOCOL_SSL | PROTOCOL_HYBRID
        );
    }

    #[tokio::test]
    async fn rdp_negotiation_rejects_servers_without_tls_security() {
        let cases = [
            (connection_confirm(&[]), "only offers Standard RDP Security"),
            (connection_confirm(&[0x02, 0x00, 0x08]), "Truncated"),
            (
                connection_confirm(&negotiation(TYPE_RDP_NEG_RSP, 0)),
                "does not use TLS",
            ),
            (
                connection_confirm(&negotiation(TYPE_RDP_NEG_FAILURE, 0x5)),
                "HYBRID_REQUIRED_BY_SERVER",
            ),
            (
                connection_confirm(&negotiation(TYPE_RDP_NEG_FAILURE, 0x2)),
                "SSL_NOT_ALLOWED_BY_SERVER",
            ),
            (
                connection_confirm(&negotiation(TYPE_RDP_NEG_FAILURE, 0x99)),
                "unknown failure code",
            ),
            (
                connection_confirm(&negotiation(0x7f, PROTOCOL_SSL)),
                "Unexpected RDP negotiation response type 0x7f",
            ),
        ];
        for (response, expected) in cases {
            let error = negotiate_with(response)
                .await
                .expect_err("no TLS handshake can follow this confirm");
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[test]
    fn every_negotiation_failure_code_has_a_protocol_name() {
        let names: Vec<_> = (1..=6).map(negotiation_failure_name).collect();
        assert_eq!(
            names,
            [
                "SSL_REQUIRED_BY_SERVER",
                "SSL_NOT_ALLOWED_BY_SERVER",
                "SSL_CERT_NOT_ON_SERVER",
                "INCONSISTENT_FLAGS",
                "HYBRID_REQUIRED_BY_SERVER",
                "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER",
            ]
        );
    }

    #[tokio::test]
    async fn rdp_negotiator_runs_the_x224_exchange() {
        let negotiator = crate::starttls::protocols::get_negotiator(
            StarttlsProtocol::RDP,
            "example.test".to_string(),
            false,
        );
        assert_eq!(negotiator.protocol(), StarttlsProtocol::RDP);
        let (mut stream, server) = stream_from_rdp_response(connection_confirm(&negotiation(
            TYPE_RDP_NEG_RSP,
            PROTOCOL_SSL,
        )))
        .await;
        negotiator
            .negotiate_starttls(&mut stream)
            .await
            .expect("RDP negotiation should succeed");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_rdp_preamble_short_response() {
        let (mut stream, server) = stream_from_rdp_response(vec![0x03, 0x00]).await;
        let err = RdpPreamble::send(&mut stream).await.unwrap_err();
        assert!(err.to_string().contains("RDP response too short"));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn rdp_preamble_reports_a_connection_reset_as_itself() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 19];
            socket.read_exact(&mut request).await.unwrap();
            socket.set_zero_linger().unwrap();
            drop(socket);
        });
        let mut stream = TcpStream::connect(addr).await.unwrap();

        let err = RdpPreamble::send(&mut stream).await.unwrap_err();
        server.await.unwrap();

        assert!(!err.to_string().contains("too short"), "{err}");
        match err {
            crate::error::TlsError::IoError { source } => {
                assert_eq!(source.kind(), std::io::ErrorKind::ConnectionReset)
            }
            other => panic!("expected the I/O error itself, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_rdp_preamble_rejects_short_declared_packet() {
        let mut response = vec![0u8; 10];
        response[0] = 0x03;
        response[3] = 0x0a;
        let (mut stream, server) = stream_from_rdp_response(response).await;

        let err = RdpPreamble::send(&mut stream).await.unwrap_err();
        assert!(err.to_string().contains("RDP response too short"));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_rdp_preamble_rejects_non_tpkt_packet() {
        let mut response = vec![0u8; 11];
        response[0] = 0x02;
        response[3] = 0x0b;
        let (mut stream, server) = stream_from_rdp_response(response).await;

        let err = RdpPreamble::send(&mut stream).await.unwrap_err();
        assert!(err.to_string().contains("not a TPKT packet"));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn rdp_preamble_names_a_tls_server_answering_with_an_alert() {
        // TLS 1.2 fatal decode_error alert, as OpenSSL answers the TPKT bytes.
        for first in [0x14u8, 0x15, 0x16, 0x17] {
            let (mut stream, server) =
                stream_from_rdp_response(vec![first, 0x03, 0x03, 0x00, 0x02, 0x02, 0x32]).await;
            let err = RdpPreamble::send(&mut stream).await.unwrap_err();
            server.await.unwrap();
            assert!(
                err.to_string().contains("TLS service, not RDP"),
                "{first:#x}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn test_rdp_preamble_rejects_unexpected_tpdu() {
        let mut response = vec![0u8; 11];
        response[0] = 0x03;
        response[3] = 0x0b;
        response[5] = 0xe0;
        let (mut stream, server) = stream_from_rdp_response(response).await;

        let err = RdpPreamble::send(&mut stream).await.unwrap_err();
        assert!(err.to_string().contains("expected CC_TPDU"));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_rdp_preamble_mismatched_length() {
        let mut response = vec![0u8; 11];
        response[0] = 0x03;
        response[2] = 0x00;
        response[3] = 0x0c; // claims 12 bytes, sends 11
        response[5] = 0xD0;
        let (mut stream, server) = stream_from_rdp_response(response).await;

        let err = RdpPreamble::send(&mut stream).await.unwrap_err();
        assert!(err.to_string().contains("RDP response too short"));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_rdp_preamble_fragmented_response() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test assertion should succeed");
        let addr = listener
            .local_addr()
            .expect("test assertion should succeed");

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = vec![0u8; 64];
            let _ = socket.read(&mut buffer).await.unwrap();
            let response = connection_confirm(&negotiation(TYPE_RDP_NEG_RSP, PROTOCOL_SSL));
            socket.write_all(&response[..4]).await.unwrap();
            socket.flush().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            socket.write_all(&response[4..]).await.unwrap();
        });

        let mut stream = TcpStream::connect(addr)
            .await
            .expect("test assertion should succeed");
        RdpPreamble::send(&mut stream)
            .await
            .expect("test assertion should succeed");

        server.await.unwrap();
    }
}
