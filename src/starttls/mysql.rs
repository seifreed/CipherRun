// MySQL STARTTLS Negotiator

use super::protocols::{StarttlsNegotiator, StarttlsProtocol};
use super::response;
use crate::Result;
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_MYSQL_STARTTLS_PACKET_SIZE: u32 = 64 * 1024;

fn packet_header(length: u32, sequence: u8) -> [u8; 4] {
    let length = length.to_le_bytes();
    [length[0], length[1], length[2], sequence]
}

/// Describe a server ERR packet (sent instead of the greeting, e.g. "Host is
/// blocked" or "Too many connections") from the bytes after its 0xff marker:
/// error_code(2, LE), an optional `#` + 5-byte SQL state, then the message.
fn describe_error_packet(body: &[u8]) -> String {
    let Some((code, message)) = body.split_first_chunk::<2>() else {
        return "Server sent a truncated error packet instead of a handshake".to_string();
    };
    let message = match message.split_first() {
        Some((b'#', rest)) if rest.len() >= 5 => &rest[5..],
        _ => message,
    };
    format!(
        "Server refused the connection with error {}: {}",
        u16::from_le_bytes(*code),
        response::reply_for_display(&String::from_utf8_lossy(message))
    )
}

/// MySQL STARTTLS negotiator
#[derive(Default)]
pub struct MysqlNegotiator;

impl MysqlNegotiator {
    pub fn new() -> Self {
        Self
    }

    /// Parse MySQL packet
    async fn read_packet(stream: &mut TcpStream) -> Result<Vec<u8>> {
        // MySQL packet format:
        // 3 bytes: payload length
        // 1 byte: sequence number
        // N bytes: payload

        let mut header = [0u8; 4];
        stream.read_exact(&mut header).await?;

        let length = u32::from_le_bytes([header[0], header[1], header[2], 0]);
        let _sequence = header[3];

        if length > MAX_MYSQL_STARTTLS_PACKET_SIZE {
            return Err(crate::error::TlsError::StarttlsError {
                protocol: "MySQL".to_string(),
                details: format!(
                    "Packet too large: {} bytes (max {})",
                    length, MAX_MYSQL_STARTTLS_PACKET_SIZE
                ),
            });
        }

        let mut payload = vec![0u8; length as usize];
        stream.read_exact(&mut payload).await?;

        Ok(payload)
    }

    /// Send MySQL packet
    async fn send_packet(stream: &mut TcpStream, payload: &[u8], sequence: u8) -> Result<()> {
        const MAX_MYSQL_PACKET_SIZE: usize = 0x00ff_ffff;
        if payload.len() > MAX_MYSQL_PACKET_SIZE {
            return Err(crate::error::TlsError::StarttlsError {
                protocol: "MySQL".to_string(),
                details: format!("Packet too large to send: {} bytes", payload.len()),
            });
        }
        let length = payload.len() as u32;
        let header = packet_header(length, sequence);

        stream.write_all(&header).await?;
        stream.write_all(payload).await?;
        stream.flush().await?;

        Ok(())
    }
}

#[async_trait]
impl StarttlsNegotiator for MysqlNegotiator {
    async fn negotiate_starttls(&self, stream: &mut TcpStream) -> Result<()> {
        // Read initial handshake packet from server
        let handshake = Self::read_packet(stream).await?;

        // Parse MySQL Handshake v10 to find capability flags.
        // Layout: protocol_version(1) + server_version(NUL-terminated) +
        //         connection_id(4) + auth_plugin_data_part_1(8) + filler(1) +
        //         capability_flags_lower(2)
        let Some((&protocol_version, handshake_rest)) = handshake.split_first() else {
            return Err(crate::error::TlsError::StarttlsError {
                protocol: "MySQL".to_string(),
                details: "Empty MySQL handshake packet".to_string(),
            });
        };
        if protocol_version == 0xff {
            return Err(crate::error::TlsError::StarttlsError {
                protocol: "MySQL".to_string(),
                details: describe_error_packet(handshake_rest),
            });
        }
        if protocol_version != 0x0a {
            return Err(crate::error::TlsError::StarttlsError {
                protocol: "MySQL".to_string(),
                details: "Not a MySQL Handshake v10 packet".to_string(),
            });
        }

        // Find end of null-terminated server version string
        let version_end = handshake_rest.iter().position(|&b| b == 0).ok_or_else(|| {
            crate::error::TlsError::StarttlsError {
                protocol: "MySQL".to_string(),
                details: "Malformed handshake: no null terminator in version string".to_string(),
            }
        })?;
        // Capability flags offset: 1 (protocol) + version_end + 1 (null) + 4 (conn_id) + 8 (auth) + 1 (filler)
        let cap_offset = 1 + version_end + 1 + 4 + 8 + 1;
        if cap_offset + 2 > handshake.len() {
            return Err(crate::error::TlsError::StarttlsError {
                protocol: "MySQL".to_string(),
                details: "Handshake packet too short for capability flags".to_string(),
            });
        }

        let capabilities = u16::from_le_bytes([handshake[cap_offset], handshake[cap_offset + 1]]);
        const CLIENT_SSL: u16 = 0x0800;

        if capabilities & CLIENT_SSL == 0 {
            return Err(crate::error::TlsError::StarttlsError {
                protocol: "MySQL".to_string(),
                details: "Server does not support SSL".to_string(),
            });
        }

        // Send SSL request (handshake response with CLIENT_SSL capability)
        let mut ssl_request = [0u8; 32];

        // Client capabilities (4 bytes) - include CLIENT_SSL
        let client_caps: u32 = 0x0000A685 | (CLIENT_SSL as u32);
        ssl_request[0..4].copy_from_slice(&client_caps.to_le_bytes());

        // Max packet size (4 bytes)
        ssl_request[4..8].copy_from_slice(&0x01000000u32.to_le_bytes());

        // Character set (1 byte) - utf8mb4
        ssl_request[8] = 45;

        // Reserved (23 bytes of zeros already in vec)

        Self::send_packet(stream, &ssl_request, 1).await?;

        // Server should now expect TLS handshake
        Ok(())
    }

    fn protocol(&self) -> StarttlsProtocol {
        StarttlsProtocol::MYSQL
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mysql_negotiator_creation() {
        let negotiator = MysqlNegotiator::new();
        assert_eq!(negotiator.protocol(), StarttlsProtocol::MYSQL);
    }

    fn minimal_handshake(capabilities: [u8; 2]) -> Vec<u8> {
        let mut handshake = Vec::new();
        handshake.push(0x0a); // protocol version 10
        handshake.extend_from_slice(b"5\0"); // version string "5" + null
        handshake.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]); // conn_id
        handshake.extend_from_slice(&[0x00; 8]); // auth_plugin_data_part_1
        handshake.push(0x00); // filler
        handshake.extend_from_slice(&capabilities);
        handshake
    }

    async fn local_listener() -> (tokio::net::TcpListener, std::net::SocketAddr) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test assertion should succeed");
        let addr = listener
            .local_addr()
            .expect("test assertion should succeed");
        (listener, addr)
    }

    #[tokio::test]
    async fn test_mysql_packet_roundtrip() {
        let (listener, addr) = local_listener().await;

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();

            let payload = vec![0x01, 0x02, 0x03, 0x04];
            MysqlNegotiator::send_packet(&mut socket, &payload, 0)
                .await
                .unwrap();

            let mut recv_header = [0u8; 4];
            socket.read_exact(&mut recv_header).await.unwrap();
            let recv_len = u32::from_le_bytes([recv_header[0], recv_header[1], recv_header[2], 0]);
            let mut recv_payload = vec![0u8; recv_len as usize];
            socket.read_exact(&mut recv_payload).await.unwrap();

            (payload, recv_payload, recv_header[3])
        });

        let mut stream = TcpStream::connect(addr)
            .await
            .expect("test assertion should succeed");

        let payload = MysqlNegotiator::read_packet(&mut stream)
            .await
            .expect("test assertion should succeed");
        assert_eq!(payload, vec![0x01, 0x02, 0x03, 0x04]);

        let send_payload = vec![0xaa, 0xbb, 0xcc];
        MysqlNegotiator::send_packet(&mut stream, &send_payload, 7)
            .await
            .expect("test assertion should succeed");

        let (_sent_payload, recv_payload, seq) = server.await.unwrap();
        assert_eq!(recv_payload, send_payload);
        assert_eq!(seq, 7);
    }

    #[tokio::test]
    async fn test_mysql_read_packet_rejects_oversized_header_before_body() {
        let (listener, addr) = local_listener().await;

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let len = MAX_MYSQL_STARTTLS_PACKET_SIZE + 1;
            let header = packet_header(len, 0);
            socket.write_all(&header).await.unwrap();
        });

        let mut stream = TcpStream::connect(addr)
            .await
            .expect("test assertion should succeed");

        let result = MysqlNegotiator::read_packet(&mut stream).await;

        assert!(result.is_err());
        let _ = server.await;
    }

    #[tokio::test]
    async fn test_mysql_negotiate_starttls_success() {
        let (listener, addr) = local_listener().await;

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();

            // Build a minimal valid MySQL Handshake v10 packet:
            // protocol_version(1) + version_string("5\0") + conn_id(4) +
            // auth_data(8) + filler(1) + capability_flags(2, with CLIENT_SSL)
            let handshake = minimal_handshake([0x00, 0x08]);

            MysqlNegotiator::send_packet(&mut socket, &handshake, 0)
                .await
                .unwrap();

            let mut recv_header = [0u8; 4];
            socket.read_exact(&mut recv_header).await.unwrap();
            let recv_len = u32::from_le_bytes([recv_header[0], recv_header[1], recv_header[2], 0]);
            let mut recv_payload = vec![0u8; recv_len as usize];
            socket.read_exact(&mut recv_payload).await.unwrap();

            recv_payload
        });

        let mut stream = TcpStream::connect(addr)
            .await
            .expect("test assertion should succeed");
        let negotiator = MysqlNegotiator::new();
        negotiator
            .negotiate_starttls(&mut stream)
            .await
            .expect("test assertion should succeed");

        let payload = server.await.unwrap();
        assert!(payload.len() >= 32);
        let client_caps = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
        assert_eq!(client_caps & 0x0800, 0x0800);
    }

    #[tokio::test]
    async fn test_mysql_negotiate_starttls_no_ssl() {
        let (listener, addr) = local_listener().await;

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();

            // Build a minimal valid MySQL Handshake v10 without CLIENT_SSL
            let handshake = minimal_handshake([0x00, 0x00]);

            MysqlNegotiator::send_packet(&mut socket, &handshake, 0)
                .await
                .unwrap();
        });

        let mut stream = TcpStream::connect(addr)
            .await
            .expect("test assertion should succeed");
        let negotiator = MysqlNegotiator::new();
        let result = negotiator.negotiate_starttls(&mut stream).await;
        assert!(result.is_err());

        let _ = server.await;
    }

    #[tokio::test]
    async fn test_mysql_negotiate_starttls_invalid_handshake() {
        let (listener, addr) = local_listener().await;

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();

            let handshake = vec![0x01, 0x02];
            MysqlNegotiator::send_packet(&mut socket, &handshake, 0)
                .await
                .unwrap();
        });

        let mut stream = TcpStream::connect(addr)
            .await
            .expect("test assertion should succeed");
        let negotiator = MysqlNegotiator::new();
        let result = negotiator.negotiate_starttls(&mut stream).await;
        assert!(result.is_err());

        let _ = server.await;
    }

    #[tokio::test]
    async fn test_mysql_send_packet_zero_length() {
        let (listener, addr) = local_listener().await;

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut header = [0u8; 4];
            socket.read_exact(&mut header).await.unwrap();
            header
        });

        let mut stream = TcpStream::connect(addr)
            .await
            .expect("test assertion should succeed");
        MysqlNegotiator::send_packet(&mut stream, &[], 9)
            .await
            .expect("test assertion should succeed");

        let header = server.await.unwrap();
        assert_eq!(header[0], 0x00);
        assert_eq!(header[1], 0x00);
        assert_eq!(header[2], 0x00);
        assert_eq!(header[3], 9);
    }

    #[tokio::test]
    async fn test_mysql_read_packet_rejects_truncated_header_and_payload() {
        for response in [&[0x01, 0x00][..], &[0x03, 0x00, 0x00, 0x00, 0xaa, 0xbb][..]] {
            let (listener, addr) = local_listener().await;
            let response = response.to_vec();
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                socket.write_all(&response).await.unwrap();
            });

            let mut stream = TcpStream::connect(addr).await.unwrap();
            assert!(MysqlNegotiator::read_packet(&mut stream).await.is_err());
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn test_mysql_negotiate_starttls_rejects_malformed_handshakes() {
        for handshake in [vec![], vec![0x0a, b'5'], vec![0x0a, b'5', 0]] {
            let (listener, addr) = local_listener().await;
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                MysqlNegotiator::send_packet(&mut socket, &handshake, 0)
                    .await
                    .unwrap();
            });

            let mut stream = TcpStream::connect(addr).await.unwrap();
            assert!(
                MysqlNegotiator::new()
                    .negotiate_starttls(&mut stream)
                    .await
                    .is_err()
            );
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn test_mysql_send_packet_rejects_payload_over_wire_limit() {
        let (_listener, addr) = local_listener().await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let payload = vec![0; 0x0100_0000];

        assert!(
            MysqlNegotiator::send_packet(&mut stream, &payload, 0)
                .await
                .is_err()
        );
    }

    #[test]
    fn test_describe_error_packet_variants() {
        assert_eq!(
            describe_error_packet(&[0x69]),
            "Server sent a truncated error packet instead of a handshake"
        );
        assert_eq!(
            describe_error_packet(b"\x10\x04#08004Too many connections"),
            "Server refused the connection with error 1040: Too many connections"
        );
        // A short '#' prefix is kept as part of the message.
        assert_eq!(
            describe_error_packet(b"\x10\x04#08"),
            "Server refused the connection with error 1040: #08"
        );
        assert_eq!(
            describe_error_packet(b"\x69\x04Bad\x1b[0m\n\xff"),
            "Server refused the connection with error 1129: Bad\\u{1b}[0m\\n\u{fffd}"
        );
    }

    #[tokio::test]
    async fn test_mysql_negotiate_starttls_reports_server_error_packet() {
        let (listener, addr) = local_listener().await;
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut packet = vec![0xff, 0x69, 0x04];
            packet
                .extend_from_slice(b"Host '10.0.0.1' is blocked because of many connection errors");
            MysqlNegotiator::send_packet(&mut socket, &packet, 0)
                .await
                .unwrap();
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let error = MysqlNegotiator::new()
            .negotiate_starttls(&mut stream)
            .await
            .expect_err("an ERR packet must fail the negotiation");
        let text = error.to_string();
        assert!(text.contains("error 1129"), "got: {text}");
        assert!(text.contains("is blocked"), "got: {text}");
        assert!(!text.contains("Handshake v10"), "got: {text}");
        server.await.unwrap();
    }
}
