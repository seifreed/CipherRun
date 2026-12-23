use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::time::timeout;

pub(crate) const MAX_RECORD_WITH_HEADER: usize = 32767 + 2;

pub(super) fn record_shape(data: &[u8]) -> Option<(usize, usize, usize)> {
    let first = *data.first()?;
    let second = *data.get(1)?;
    if matches!(first, 0x14..=0x18) && second == 0x03 {
        return None;
    }
    if (first & 0x80) != 0 {
        let record_len = ((first & 0x7f) as usize) << 8 | second as usize;
        Some((2, record_len, 2 + record_len))
    } else {
        let record_len = ((first & 0x3f) as usize) << 8 | second as usize;
        Some((3, record_len, 3 + record_len))
    }
}

/// Every SSLv2 cipher kind (RFC draft-hickman-netscape-ssl-00 plus the
/// DES-CBC3/DES-CBC SHA variants some servers shipped). A SERVER-HELLO is
/// only sent when the client offers a kind the server enables, so offering a
/// subset reports SSLv2 servers limited to the other kinds as not supporting
/// SSLv2 (an OpenSSL server restricted to DES-CBC3-MD5 answered with an
/// ERROR to an RC4/RC2-only offer).
const SSLV2_CIPHER_KINDS: [[u8; 3]; 9] = [
    [0x07, 0x00, 0xC0], // DES-CBC3-MD5
    [0x07, 0x01, 0xC0], // DES-CBC3-SHA
    [0x05, 0x00, 0x80], // IDEA-CBC-MD5
    [0x03, 0x00, 0x80], // RC2-CBC-MD5
    [0x01, 0x00, 0x80], // RC4-MD5
    [0x06, 0x00, 0x40], // DES-CBC-MD5
    [0x06, 0x01, 0x40], // DES-CBC-SHA
    [0x04, 0x00, 0x80], // EXP-RC2-CBC-MD5
    [0x02, 0x00, 0x80], // EXP-RC4-MD5
];

pub(in crate::protocols::tester) fn build_client_hello() -> crate::Result<Vec<u8>> {
    build_client_hello_offering(&SSLV2_CIPHER_KINDS)
}

/// An SSLv2 CLIENT-HELLO (version 2) offering `kinds`, with a 16-byte
/// challenge and no session id.
pub(crate) fn build_client_hello_offering(kinds: &[[u8; 3]]) -> crate::Result<Vec<u8>> {
    let cipher_spec_len = u16::try_from(kinds.len() * 3)
        .map_err(|_| crate::TlsError::Other("SSLv2 ClientHello too long".to_string()))?;
    let mut body = vec![0x01, 0x00, 0x02];
    body.extend_from_slice(&cipher_spec_len.to_be_bytes());
    body.extend_from_slice(&[0x00, 0x00]); // session_id_length
    body.extend_from_slice(&[0x00, 0x10]); // challenge_length
    for kind in kinds {
        body.extend_from_slice(kind);
    }
    body.extend_from_slice(&[
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10,
    ]);
    encode_client_hello_body(body)
}

fn encode_client_hello_body(body: Vec<u8>) -> crate::Result<Vec<u8>> {
    let len = body.len();
    let len = u8::try_from(len)
        .map_err(|_| crate::TlsError::Other("SSLv2 ClientHello too long".to_string()))?;
    let mut hello = vec![0x80, len];
    hello.extend_from_slice(&body);
    Ok(hello)
}

pub(crate) async fn read_complete_record(
    stream: &mut tokio::net::TcpStream,
    max_len: usize,
    read_timeout: Duration,
) -> std::io::Result<Vec<u8>> {
    let mut response = vec![0u8; max_len];
    let mut total = 0usize;

    loop {
        if total >= response.len() {
            break;
        }
        let n = match timeout(read_timeout, stream.read(&mut response[total..])).await {
            Ok(Ok(n)) => n,
            Ok(Err(err)) => return Err(err),
            // Silence is not a close: the caller must not read it as a refusal.
            Err(_) if total == 0 => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "no SSLv2 reply before the read timeout",
                ));
            }
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
        total += n;
        if total >= 2 {
            let Some((header_len, _record_len, record_total)) =
                record_shape(response.get(..total).unwrap_or(&[]))
            else {
                continue;
            };
            if total < header_len {
                continue;
            }
            if record_total > response.len() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "SSLv2 probe response length exceeds buffer",
                ));
            }
            if total >= record_total {
                break;
            }
        }
    }

    response.truncate(total);
    Ok(response)
}

/// How an SSLv2 peer answered a CLIENT-HELLO.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Sslv2Reply {
    /// SERVER-HELLO with the cipher kinds the server shares with the client.
    ServerHello(Vec<[u8; 3]>),
    /// SSLv2 ERROR (e.g. NO-CIPHER) or a TLS record: no SSLv2 handshake.
    Refused,
    /// Empty, truncated or malformed: the answer proves nothing.
    Unusable(&'static str),
}

/// Classify a complete SSLv2 reply record and, for a SERVER-HELLO, extract
/// its CIPHER-SPECS-DATA (after the certificate, before the connection id).
pub(crate) fn parse_reply(record: &[u8]) -> Sslv2Reply {
    if record.len() < 2 {
        return Sslv2Reply::Unusable("no SSLv2 record");
    }
    let Some((header_len, _, record_total)) = record_shape(record) else {
        return Sslv2Reply::Refused;
    };
    let Some(body) = record.get(header_len..record_total) else {
        return Sslv2Reply::Unusable("truncated SSLv2 record");
    };
    match body.first() {
        Some(0x00) => Sslv2Reply::Refused,
        Some(0x04) => server_hello_kinds(body),
        _ => Sslv2Reply::Unusable("not an SSLv2 SERVER-HELLO"),
    }
}

fn server_hello_kinds(body: &[u8]) -> Sslv2Reply {
    let field = |at: usize| {
        body.get(at..at + 2)
            .map(|bytes| usize::from(u16::from_be_bytes([bytes[0], bytes[1]])))
    };
    let (Some(cert_len), Some(specs_len)) = (field(5), field(7)) else {
        return Sslv2Reply::Unusable("truncated SSLv2 SERVER-HELLO");
    };
    let specs_at = 11 + cert_len;
    match body.get(specs_at..specs_at + specs_len) {
        Some(specs) if specs_len % 3 == 0 => {
            Sslv2Reply::ServerHello(specs.as_chunks::<3>().0.to_vec())
        }
        _ => Sslv2Reply::Unusable("malformed SSLv2 SERVER-HELLO cipher list"),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;
    use tokio::time::sleep;

    async fn read_from_local_peer(response: &'static [u8], max_len: usize) -> io::Result<Vec<u8>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept local probe");
            stream
                .write_all(response)
                .await
                .expect("write local probe response");
        });
        let mut stream = tokio::net::TcpStream::connect(address).await?;
        let result = read_complete_record(&mut stream, max_len, Duration::from_secs(1)).await;
        server.await.expect("local probe task should finish");
        result
    }

    #[test]
    fn record_shape_accepts_short_and_long_ssl_v2_headers() {
        assert_eq!(record_shape(&[]), None);
        assert_eq!(record_shape(&[0x80]), None);
        assert_eq!(record_shape(&[0x16, 0x03, 0x03]), None);
        assert_eq!(record_shape(&[0x80, 0x03]), Some((2, 3, 5)));
        assert_eq!(record_shape(&[0x01, 0x02]), Some((3, 258, 261)));
    }

    #[test]
    fn client_hello_offers_every_sslv2_cipher_kind() {
        // Regression: the probe offered only RC4-MD5, EXP-RC4-MD5 and
        // RC2-CBC-MD5, so a server limited to DES-CBC3-MD5 answered with an
        // ERROR and SSLv2 was reported as not supported.
        let hello = build_client_hello().expect("fixed ClientHello should build");
        let spec_len = usize::from(u16::from_be_bytes([hello[5], hello[6]]));
        let challenge_len = usize::from(u16::from_be_bytes([hello[9], hello[10]]));
        let (specs, rest) = hello[11..11 + spec_len].as_chunks::<3>();

        assert!(rest.is_empty());
        assert_eq!(specs, SSLV2_CIPHER_KINDS);
        assert!(specs.contains(&[0x07, 0x00, 0xC0]));
        assert_eq!(challenge_len, 16);
        assert_eq!(hello.len(), 11 + spec_len + challenge_len);
    }

    #[test]
    fn reply_parser_extracts_the_server_hello_cipher_list() {
        // SERVER-HELLO: 3-byte certificate, two kinds, 2-byte connection id.
        let mut hello = vec![0x80, 0x15, 0x04, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03];
        hello.extend_from_slice(&[0x00, 0x06, 0x00, 0x02, 0xAA, 0xAA, 0xAA]);
        hello.extend_from_slice(&[0x07, 0x00, 0xC0, 0x01, 0x00, 0x80, 0xBB, 0xBB]);
        assert_eq!(
            parse_reply(&hello),
            Sslv2Reply::ServerHello(vec![[0x07, 0x00, 0xC0], [0x01, 0x00, 0x80]])
        );

        // A 3-byte header (padding byte) is accepted too.
        let mut padded = vec![0x00, 0x0C, 0x00, 0x04, 0x00, 0x01, 0x00, 0x02];
        padded.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        assert_eq!(parse_reply(&padded), Sslv2Reply::ServerHello(Vec::new()));
    }

    #[test]
    fn reply_parser_separates_refusals_from_unusable_answers() {
        assert_eq!(
            parse_reply(&[0x80, 0x03, 0x00, 0x00, 0x01]),
            Sslv2Reply::Refused
        );
        assert_eq!(
            parse_reply(&[0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x28]),
            Sslv2Reply::Refused
        );
        for unusable in [
            &[][..],
            &[0x80][..],
            &[0x80, 0x05, 0x04][..],
            &[0x80, 0x01, 0x02][..],
            &[0x80, 0x03, 0x04, 0x00, 0x01][..],
            // cipher-specs length 4 is not a multiple of 3
            &[
                0x80, 0x0F, 0x04, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x01,
                0x02, 0x03, 0x04,
            ][..],
            // cipher-specs length runs past the record
            &[
                0x80, 0x0B, 0x04, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00,
            ][..],
        ] {
            assert!(
                matches!(parse_reply(unusable), Sslv2Reply::Unusable(_)),
                "{unusable:02x?}"
            );
        }
    }

    #[test]
    fn client_hello_encodes_the_body_length_and_rejects_oversized_bodies() {
        let hello = build_client_hello().expect("fixed ClientHello should build");
        assert_eq!(hello[0], 0x80);
        assert_eq!(usize::from(hello[1]) + 2, hello.len());

        let error = encode_client_hello_body(vec![0; usize::from(u8::MAX) + 1])
            .expect_err("body length does not fit the SSLv2 header");
        assert!(error.to_string().contains("SSLv2 ClientHello too long"));

        // A cipher list whose byte length overflows the u16 length field.
        let kinds = vec![[0x01, 0x00, 0x80]; usize::from(u16::MAX) / 3 + 1];
        let error = build_client_hello_offering(&kinds)
            .expect_err("cipher spec length does not fit the u16 field");
        assert!(error.to_string().contains("SSLv2 ClientHello too long"));
    }

    #[tokio::test]
    async fn complete_record_reader_handles_empty_partial_tls_and_complete_responses() {
        for response in [
            &[][..],
            &[0x80][..],
            &[0x16, 0x03, 0x01][..],
            &[0x80, 0x01, 0x04][..],
        ] {
            assert_eq!(
                read_from_local_peer(response, 8).await.unwrap(),
                response,
                "response {response:02x?}"
            );
        }

        assert_eq!(
            read_from_local_peer(&[], 0).await.unwrap(),
            Vec::<u8>::new()
        );
    }

    #[tokio::test]
    async fn complete_record_reader_rejects_records_larger_than_its_buffer() {
        let error = read_from_local_peer(&[0x80, 0x03], 3)
            .await
            .expect_err("declared record cannot exceed the output buffer");

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn complete_record_reader_waits_for_a_three_byte_header() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let address = listener
            .local_addr()
            .expect("listener address should exist");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("client should connect");
            stream
                .write_all(&[0x01, 0x01])
                .await
                .expect("partial SSLv2 header should be written");
            sleep(Duration::from_millis(20)).await;
        });
        let mut stream = tokio::net::TcpStream::connect(address)
            .await
            .expect("client should connect");

        let response = read_complete_record(&mut stream, 300, Duration::from_secs(1))
            .await
            .expect("partial header followed by EOF should be preserved");

        assert_eq!(response, [0x01, 0x01]);
        server.await.expect("server task should finish");
    }

    #[tokio::test]
    async fn complete_record_reader_reports_silence_as_a_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let address = listener
            .local_addr()
            .expect("listener address should exist");
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.expect("client should connect");
            sleep(Duration::from_millis(50)).await;
        });
        let mut stream = tokio::net::TcpStream::connect(address)
            .await
            .expect("client should connect");

        let error = read_complete_record(&mut stream, 8, Duration::from_millis(10))
            .await
            .expect_err("a read timeout with no bytes is not an empty reply");

        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        server.await.expect("server task should finish");
    }

    #[tokio::test]
    async fn complete_record_reader_keeps_partial_bytes_when_the_peer_goes_silent() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let address = listener
            .local_addr()
            .expect("listener address should exist");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("client should connect");
            stream
                .write_all(&[0x80])
                .await
                .expect("partial SSLv2 header should be written");
            sleep(Duration::from_millis(100)).await;
        });
        let mut stream = tokio::net::TcpStream::connect(address)
            .await
            .expect("client should connect");

        let response = read_complete_record(&mut stream, 8, Duration::from_millis(30))
            .await
            .expect("bytes read before the timeout are returned");

        assert_eq!(response, [0x80]);
        server.await.expect("server task should finish");
    }
}
