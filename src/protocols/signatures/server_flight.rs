//! Reading the server's TLS 1.2 handshake flight up to the ServerKeyExchange
//! so the signature scheme the server actually used can be compared with the
//! single scheme a probe offered.

use crate::constants::TLS_RECORD_HEADER_SIZE;
use tokio::io::{AsyncRead, AsyncReadExt};

const CONTENT_TYPE_ALERT: u8 = 0x15;
const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const HANDSHAKE_SERVER_HELLO: u8 = 0x02;
const HANDSHAKE_SERVER_KEY_EXCHANGE: u8 = 0x0c;
const HANDSHAKE_SERVER_HELLO_DONE: u8 = 0x0e;
/// Upper bound on handshake bytes read before giving up (certificate chains
/// are the bulk of the flight).
const MAX_FLIGHT_BYTES: usize = 128 * 1024;

/// What the server's first flight revealed about its signature scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ServerFlight {
    /// The ServerKeyExchange was signed with this scheme.
    Signed(u16),
    /// The server refused the ClientHello with an alert.
    Alert,
    /// The flight ended, or could not be parsed, before a signature scheme
    /// was seen.
    Undetermined,
}

/// Read TLS records until the ServerKeyExchange signature scheme is known.
pub(super) async fn read_server_flight<S>(stream: &mut S) -> ServerFlight
where
    S: AsyncRead + Unpin,
{
    let mut handshake = Vec::new();
    let mut seen_handshake_record = false;

    while handshake.len() <= MAX_FLIGHT_BYTES {
        let mut header = [0u8; TLS_RECORD_HEADER_SIZE];
        if stream.read_exact(&mut header).await.is_err() {
            return ServerFlight::Undetermined;
        }
        let Some(total_len) = crate::protocols::tls_record::total_len(&header) else {
            return ServerFlight::Undetermined;
        };
        let mut body = vec![0u8; total_len - TLS_RECORD_HEADER_SIZE];
        if stream.read_exact(&mut body).await.is_err() {
            return ServerFlight::Undetermined;
        }

        match header[0] {
            CONTENT_TYPE_ALERT if !seen_handshake_record => return ServerFlight::Alert,
            CONTENT_TYPE_HANDSHAKE => {
                seen_handshake_record = true;
                handshake.extend_from_slice(&body);
                if let Some(flight) = scan_handshake_messages(&handshake) {
                    return flight;
                }
            }
            _ => return ServerFlight::Undetermined,
        }
    }

    ServerFlight::Undetermined
}

/// Walk the complete handshake messages buffered so far. Returns `None` when
/// more records are needed.
fn scan_handshake_messages(handshake: &[u8]) -> Option<ServerFlight> {
    let mut offset = 0;
    let mut ecdhe = None;

    while let Some(header) = handshake.get(offset..offset + 4) {
        let length =
            usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3]);
        let body = handshake.get(offset + 4..offset + 4 + length)?;

        match header[0] {
            HANDSHAKE_SERVER_HELLO => match server_hello_uses_ecdhe(body) {
                Some(uses_ecdhe) => ecdhe = Some(uses_ecdhe),
                None => return Some(ServerFlight::Undetermined),
            },
            HANDSHAKE_SERVER_KEY_EXCHANGE => {
                return Some(
                    ecdhe
                        .and_then(|ecdhe| ske_signature_scheme(body, ecdhe))
                        .map_or(ServerFlight::Undetermined, ServerFlight::Signed),
                );
            }
            HANDSHAKE_SERVER_HELLO_DONE => return Some(ServerFlight::Undetermined),
            _ => {}
        }
        offset += 4 + length;
    }

    None
}

/// Whether the ServerHello selected an ECDHE suite (0xC0xx or the ECDHE
/// ChaCha20 suites); every other suite the probe offers is DHE.
fn server_hello_uses_ecdhe(body: &[u8]) -> Option<bool> {
    let session_id_len = usize::from(*body.get(34)?);
    let cipher = body.get(35 + session_id_len..37 + session_id_len)?;
    Some(cipher[0] == 0xc0 || matches!(cipher, [0xcc, 0xa8] | [0xcc, 0xa9]))
}

/// Extract the TLS 1.2 SignatureAndHashAlgorithm of a ServerKeyExchange.
fn ske_signature_scheme(body: &[u8], ecdhe: bool) -> Option<u16> {
    let params_len = if ecdhe {
        // curve_type(1) named_curve(2) public_key<1..2^8-1>
        4 + usize::from(*body.get(3)?)
    } else {
        // dh_p, dh_g, dh_Ys: three <1..2^16-1> vectors
        let mut offset = 0;
        for _ in 0..3 {
            let len = body.get(offset..offset + 2)?;
            offset += 2 + usize::from(u16::from_be_bytes([len[0], len[1]]));
        }
        offset
    };
    let scheme = body.get(params_len..params_len + 2)?;
    Some(u16::from_be_bytes([scheme[0], scheme[1]]))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(super) mod tests {
    use super::*;

    fn handshake_message(kind: u8, body: &[u8]) -> Vec<u8> {
        let len = body.len();
        let mut message = vec![kind, (len >> 16) as u8, (len >> 8) as u8, len as u8];
        message.extend_from_slice(body);
        message
    }

    fn record(content_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut record = vec![content_type, 0x03, 0x03];
        record.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        record.extend_from_slice(payload);
        record
    }

    pub(in crate::protocols::signatures) fn server_hello(cipher: u16) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&cipher.to_be_bytes());
        body.push(0);
        handshake_message(HANDSHAKE_SERVER_HELLO, &body)
    }

    pub(in crate::protocols::signatures) fn ecdhe_ske(scheme: u16) -> Vec<u8> {
        let mut body = vec![0x03, 0x00, 0x17, 0x04, 1, 2, 3, 4];
        body.extend_from_slice(&scheme.to_be_bytes());
        body.extend_from_slice(&[0x00, 0x02, 0xaa, 0xbb]);
        handshake_message(HANDSHAKE_SERVER_KEY_EXCHANGE, &body)
    }

    fn dhe_ske(scheme: u16) -> Vec<u8> {
        let mut body = Vec::new();
        for value in [&[0xffu8; 64][..], &[2][..], &[7u8; 64][..]] {
            body.extend_from_slice(&(value.len() as u16).to_be_bytes());
            body.extend_from_slice(value);
        }
        body.extend_from_slice(&scheme.to_be_bytes());
        body.extend_from_slice(&[0x00, 0x01, 0xcc]);
        handshake_message(HANDSHAKE_SERVER_KEY_EXCHANGE, &body)
    }

    /// A ServerHello and ServerKeyExchange in one handshake record.
    pub(in crate::protocols::signatures) fn ecdhe_flight(scheme: u16) -> Vec<u8> {
        let mut payload = server_hello(0xc02f);
        payload.extend_from_slice(&ecdhe_ske(scheme));
        record(CONTENT_TYPE_HANDSHAKE, &payload)
    }

    async fn read(bytes: Vec<u8>) -> ServerFlight {
        read_server_flight(&mut bytes.as_slice()).await
    }

    #[tokio::test]
    async fn reads_ecdhe_and_dhe_signature_schemes_across_records() {
        assert_eq!(
            read(ecdhe_flight(0x0401)).await,
            ServerFlight::Signed(0x0401)
        );

        let mut split = record(CONTENT_TYPE_HANDSHAKE, &server_hello(0x009e));
        split.extend_from_slice(&record(
            CONTENT_TYPE_HANDSHAKE,
            &handshake_message(0x0b, &[0; 10]),
        ));
        split.extend_from_slice(&record(CONTENT_TYPE_HANDSHAKE, &dhe_ske(0x0201)));
        assert_eq!(read(split).await, ServerFlight::Signed(0x0201));

        let mut chacha = server_hello(0xcca9);
        chacha.extend_from_slice(&ecdhe_ske(0x0403));
        assert_eq!(
            read(record(CONTENT_TYPE_HANDSHAKE, &chacha)).await,
            ServerFlight::Signed(0x0403)
        );
    }

    #[tokio::test]
    async fn alerts_and_incomplete_flights_are_classified() {
        assert_eq!(
            read(record(CONTENT_TYPE_ALERT, &[2, 40])).await,
            ServerFlight::Alert
        );
        assert_eq!(read(Vec::new()).await, ServerFlight::Undetermined);
        assert_eq!(
            read(vec![0x16, 0x03, 0x03, 0xff, 0xff]).await,
            ServerFlight::Undetermined
        );
        assert_eq!(
            read(vec![0x16, 0x03, 0x03, 0x00, 0x05, 0x02]).await,
            ServerFlight::Undetermined
        );
        // An alert after the ServerHello is not a refusal of the ClientHello.
        let mut late_alert = record(CONTENT_TYPE_HANDSHAKE, &server_hello(0xc02f));
        late_alert.extend_from_slice(&record(CONTENT_TYPE_ALERT, &[2, 40]));
        assert_eq!(read(late_alert).await, ServerFlight::Undetermined);
        // ServerHelloDone without a ServerKeyExchange (static RSA).
        let mut no_ske = server_hello(0x009c);
        no_ske.extend_from_slice(&handshake_message(HANDSHAKE_SERVER_HELLO_DONE, &[]));
        assert_eq!(
            read(record(CONTENT_TYPE_HANDSHAKE, &no_ske)).await,
            ServerFlight::Undetermined
        );
        // ServerKeyExchange before any ServerHello, and truncated parameters.
        assert_eq!(
            read(record(CONTENT_TYPE_HANDSHAKE, &ecdhe_ske(0x0401))).await,
            ServerFlight::Undetermined
        );
        let mut truncated = server_hello(0xc02f);
        truncated.extend_from_slice(&handshake_message(
            HANDSHAKE_SERVER_KEY_EXCHANGE,
            &[0x03, 0x00],
        ));
        assert_eq!(
            read(record(CONTENT_TYPE_HANDSHAKE, &truncated)).await,
            ServerFlight::Undetermined
        );
        // A malformed ServerHello ends the scan.
        assert_eq!(
            read(record(
                CONTENT_TYPE_HANDSHAKE,
                &handshake_message(HANDSHAKE_SERVER_HELLO, &[3])
            ))
            .await,
            ServerFlight::Undetermined
        );
        // Application data instead of a handshake.
        assert_eq!(
            read(record(0x17, &[0; 4])).await,
            ServerFlight::Undetermined
        );
    }

    #[tokio::test]
    async fn oversized_flights_without_key_exchange_are_undetermined() {
        let filler = handshake_message(0x0b, &[0; 16000]);
        let mut bytes = record(CONTENT_TYPE_HANDSHAKE, &server_hello(0xc02f));
        for _ in 0..10 {
            bytes.extend_from_slice(&record(CONTENT_TYPE_HANDSHAKE, &filler));
        }
        assert_eq!(read(bytes).await, ServerFlight::Undetermined);
    }
}
