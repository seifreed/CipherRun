// Raw-handshake certificate retrieval for legacy-only servers.
//
// Up to TLS 1.2 the server's Certificate message is sent in clear text, so the
// chain can be read from a ClientHello/ServerHello exchange without completing
// the handshake. This reaches servers whose only cipher suites (3DES, RC4,
// export, NULL, ...) neither rustls nor the linked OpenSSL build can negotiate;
// without it those servers would report no certificate and grade "Unverified".

use crate::Result;
use crate::protocols::Protocol;
use crate::protocols::handshake::ClientHelloBuilder;
use crate::utils::network::Target;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

const CONTENT_TYPE_ALERT: u8 = 0x15;
const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const HANDSHAKE_SERVER_HELLO: u8 = 0x02;
const HANDSHAKE_CERTIFICATE: u8 = 0x0b;
const HANDSHAKE_CERTIFICATE_STATUS: u8 = 0x16;
/// RFC 6962 `signed_certificate_timestamp` TLS extension.
const EXTENSION_SIGNED_CERTIFICATE_TIMESTAMP: u16 = 0x0012;
const HANDSHAKE_SERVER_HELLO_DONE: u8 = 0x0e;

/// Upper bound for the buffered server flight (large chains plus key exchange).
const MAX_SERVER_FLIGHT_BYTES: usize = 256 * 1024;

/// Cipher suites offered by the raw ClientHello: modern AES/ChaCha suites plus
/// every legacy family a server might be limited to.
const OFFERED_CIPHER_SUITES: &[u16] = &[
    0xc02f, 0xc030, 0xc02b, 0xc02c, 0xcca8, 0xcca9, 0x009e, 0x009f, 0x009c, 0x009d, // AEAD
    0xc013, 0xc014, 0xc009, 0xc00a, 0xc027, 0xc028, 0xc023, 0xc024, // ECDHE CBC
    0x0033, 0x0039, 0x0067, 0x006b, 0x002f, 0x0035, 0x003c, 0x003d, // DHE/RSA CBC
    0x0041, 0x0084, 0x0045, 0x0088, 0x0096, 0x0007, // Camellia, SEED, IDEA
    0xc012, 0xc008, 0x0016, 0x0013, 0x000a, // 3DES
    0xc011, 0xc007, 0x0005, 0x0004, // RC4
    0x0015, 0x0012, 0x0009, // DES
    0x0014, 0x0011, 0x0008, 0x0006, 0x0003, 0x0062, 0x0064, // EXPORT
    0xc010, 0xc006, 0x003b, 0x0002, 0x0001, // NULL
];

/// Fetch the DER certificate chain from a raw TLS 1.2 ClientHello exchange.
pub(crate) async fn fetch_certificate_chain(
    target: &Target,
    sni: Option<&str>,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_hostname: &str,
    starttls_server_mode: bool,
    timeout: Duration,
) -> Result<Vec<Vec<u8>>> {
    let flight = fetch_server_flight(
        target,
        sni,
        starttls,
        starttls_hostname,
        starttls_server_mode,
        timeout,
    )
    .await?;
    certificates_from_server_flight(&flight)
}

/// Send a TLS 1.2 ClientHello (with status_request and
/// signed_certificate_timestamp) and return the server's clear-text flight up
/// to ServerHelloDone.
pub(crate) async fn fetch_server_flight(
    target: &Target,
    sni: Option<&str>,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_hostname: &str,
    starttls_server_mode: bool,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let addr = target
        .socket_addrs()
        .first()
        .copied()
        .ok_or(crate::TlsError::NoSocketAddresses)?;
    let mut stream = crate::utils::network::connect_with_starttls(
        addr,
        timeout,
        starttls,
        starttls_hostname,
        starttls_server_mode,
    )
    .await?;

    let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
    builder.add_ciphers(OFFERED_CIPHER_SUITES);
    builder.add_extension(crate::protocols::Extension::new(
        EXTENSION_SIGNED_CERTIFICATE_TIMESTAMP,
        Vec::new(),
    ));
    let client_hello = builder.build_with_defaults(sni)?;
    stream.write_all(&client_hello).await?;

    let mut buffer = vec![0u8; MAX_SERVER_FLIGHT_BYTES];
    let read = crate::vulnerabilities::handshake_read::read_until_server_hello_done(
        &mut stream,
        &mut buffer,
        timeout,
    )
    .await;
    buffer.truncate(read);
    Ok(buffer)
}

/// Re-emit every complete handshake message of a server flight as its own
/// TLS record, so record-oriented parsers (OCSP stapling detection) see whole
/// messages even when the server fragmented them across records.
pub(crate) fn normalized_handshake_records(flight: &[u8]) -> Result<Vec<u8>> {
    let handshake = handshake_stream(flight)?;
    let mut records = Vec::new();
    for message in handshake_messages(&handshake) {
        let Ok(len) = u16::try_from(message.len()) else {
            break;
        };
        records.extend_from_slice(&[CONTENT_TYPE_HANDSHAKE, 0x03, 0x03]);
        records.extend_from_slice(&len.to_be_bytes());
        records.extend_from_slice(message);
    }
    Ok(records)
}

/// Concatenate the payloads of the complete handshake records in a flight.
fn handshake_stream(flight: &[u8]) -> Result<Vec<u8>> {
    let mut handshake = Vec::new();
    let mut offset = 0usize;
    while let Some(header) = flight.get(offset..offset.saturating_add(5)) {
        let record_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let body_start = offset + 5;
        let Some(body) = flight.get(body_start..body_start + record_len) else {
            break;
        };
        match header[0] {
            CONTENT_TYPE_HANDSHAKE => handshake.extend_from_slice(body),
            CONTENT_TYPE_ALERT => {
                return Err(crate::TlsError::ParseError {
                    message: "server rejected the ClientHello".to_string(),
                });
            }
            _ => {}
        }
        offset = body_start + record_len;
    }
    Ok(handshake)
}

/// Complete handshake messages (header included), stopping at a truncated one.
fn handshake_messages(handshake: &[u8]) -> Vec<&[u8]> {
    let mut messages = Vec::new();
    let mut cursor = 0usize;
    while let Some(header) = handshake.get(cursor..cursor.saturating_add(4)) {
        let end = cursor + 4 + read_u24(&header[1..]);
        let Some(message) = handshake.get(cursor..end) else {
            break;
        };
        messages.push(message);
        cursor = end;
    }
    messages
}

/// Extract the certificate list from a server handshake flight, reassembling
/// handshake messages that span several TLS records.
fn certificates_from_server_flight(flight: &[u8]) -> Result<Vec<Vec<u8>>> {
    let handshake = handshake_stream(flight)?;
    for message in handshake_messages(&handshake) {
        match message[0] {
            HANDSHAKE_CERTIFICATE => return parse_certificate_list(&message[4..]),
            HANDSHAKE_SERVER_HELLO_DONE => break,
            _ => {}
        }
    }

    Err(crate::TlsError::ParseError {
        message: "server flight carried no Certificate message".to_string(),
    })
}

/// SCT carriers outside the certificate, from a TLS 1.2 server flight or a
/// CT-enabled OpenSSL handshake.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SctCarriers {
    /// `signed_certificate_timestamp` extension data (an SCT list) of the
    /// ServerHello (TLS 1.2) or the leaf CertificateEntry (TLS 1.3)
    pub tls_extension: Option<Vec<u8>>,
    /// DER OCSP response of the CertificateStatus message
    pub ocsp_response: Option<Vec<u8>>,
}

/// Read the ServerHello SCT extension and the stapled OCSP response of a
/// server flight; a flight without a ServerHello is an error.
pub(crate) fn sct_carriers(flight: &[u8]) -> Result<SctCarriers> {
    let handshake = handshake_stream(flight)?;
    let mut carriers = SctCarriers::default();
    let mut saw_server_hello = false;
    for message in handshake_messages(&handshake) {
        match message[0] {
            HANDSHAKE_SERVER_HELLO => {
                let mut record = vec![CONTENT_TYPE_HANDSHAKE, 0x03, 0x03];
                let len = u16::try_from(message.len()).map_err(|_| malformed_flight())?;
                record.extend_from_slice(&len.to_be_bytes());
                record.extend_from_slice(message);
                let server_hello = crate::protocols::handshake::ServerHelloParser::parse(&record)?;
                carriers.tls_extension = server_hello
                    .extensions
                    .into_iter()
                    .find(|ext| ext.extension_type == EXTENSION_SIGNED_CERTIFICATE_TIMESTAMP)
                    .map(|ext| ext.data);
                saw_server_hello = true;
            }
            // CertificateStatus: status_type ocsp(1) + u24 length + OCSPResponse
            HANDSHAKE_CERTIFICATE_STATUS => {
                let body = &message[4..];
                let response_len = body.get(1..4).map(read_u24).ok_or_else(malformed_flight)?;
                let response = body
                    .get(4..4 + response_len)
                    .filter(|_| body[0] == 0x01)
                    .ok_or_else(malformed_flight)?;
                carriers.ocsp_response = Some(response.to_vec());
            }
            HANDSHAKE_SERVER_HELLO_DONE => break,
            _ => {}
        }
    }
    if !saw_server_hello {
        return Err(malformed_flight());
    }
    Ok(carriers)
}

fn malformed_flight() -> crate::TlsError {
    crate::TlsError::ParseError {
        message: "server flight carried no readable ServerHello or CertificateStatus".to_string(),
    }
}

fn parse_certificate_list(body: &[u8]) -> Result<Vec<Vec<u8>>> {
    let malformed = || crate::TlsError::ParseError {
        message: "malformed Certificate message".to_string(),
    };
    let list_len = body.get(..3).map(read_u24).ok_or_else(malformed)?;
    let list = body.get(3..3 + list_len).ok_or_else(malformed)?;

    let mut certificates = Vec::new();
    let mut cursor = 0usize;
    while cursor < list.len() {
        let der_len = list
            .get(cursor..cursor + 3)
            .map(read_u24)
            .ok_or_else(malformed)?;
        let der = list
            .get(cursor + 3..cursor + 3 + der_len)
            .ok_or_else(malformed)?;
        certificates.push(der.to_vec());
        cursor += 3 + der_len;
    }
    if certificates.is_empty() {
        return Err(malformed());
    }
    Ok(certificates)
}

fn read_u24(bytes: &[u8]) -> usize {
    (usize::from(bytes[0]) << 16) | (usize::from(bytes[1]) << 8) | usize::from(bytes[2])
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn u24(len: usize) -> [u8; 3] {
        [(len >> 16) as u8, (len >> 8) as u8, len as u8]
    }

    fn handshake_message(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut message = vec![kind];
        message.extend_from_slice(&u24(body.len()));
        message.extend_from_slice(body);
        message
    }

    fn records(content_type: u8, payload: &[u8], fragment: usize) -> Vec<u8> {
        payload
            .chunks(fragment)
            .flat_map(|chunk| {
                let mut record = vec![content_type, 0x03, 0x03];
                record.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                record.extend_from_slice(chunk);
                record
            })
            .collect()
    }

    fn certificate_body(ders: &[&[u8]]) -> Vec<u8> {
        let entries: Vec<u8> = ders
            .iter()
            .flat_map(|der| {
                let mut entry = u24(der.len()).to_vec();
                entry.extend_from_slice(der);
                entry
            })
            .collect();
        let mut body = u24(entries.len()).to_vec();
        body.extend_from_slice(&entries);
        body
    }

    #[test]
    fn reassembles_a_certificate_message_split_across_records() {
        let mut flight = handshake_message(0x02, &[0x03, 0x03, 0x00]);
        flight.extend(handshake_message(
            HANDSHAKE_CERTIFICATE,
            &certificate_body(&[b"leaf-der", b"intermediate-der"]),
        ));
        flight.extend(handshake_message(HANDSHAKE_SERVER_HELLO_DONE, &[]));
        let mut wire = records(CONTENT_TYPE_HANDSHAKE, &flight, 7);
        // A trailing partial record is ignored.
        wire.extend_from_slice(&[CONTENT_TYPE_HANDSHAKE, 0x03, 0x03, 0x00, 0x10]);

        assert_eq!(
            certificates_from_server_flight(&wire).expect("chain should parse"),
            vec![b"leaf-der".to_vec(), b"intermediate-der".to_vec()]
        );
    }

    #[test]
    fn rejects_alerts_missing_and_malformed_certificate_messages() {
        let alert = records(CONTENT_TYPE_ALERT, &[0x02, 0x28], 16);
        assert!(certificates_from_server_flight(&alert).is_err());

        let mut no_certificate = handshake_message(0x02, &[0x03, 0x03]);
        no_certificate.extend(handshake_message(HANDSHAKE_SERVER_HELLO_DONE, &[]));
        let mut wire = records(0x14, &[0x01], 16);
        wire.extend(records(CONTENT_TYPE_HANDSHAKE, &no_certificate, 64));
        assert!(certificates_from_server_flight(&wire).is_err());

        // Truncated handshake message.
        let truncated = records(
            CONTENT_TYPE_HANDSHAKE,
            &[HANDSHAKE_CERTIFICATE, 0, 0, 9],
            16,
        );
        assert!(certificates_from_server_flight(&truncated).is_err());

        for body in [
            vec![0u8, 0],           // list length truncated
            vec![0, 0, 5, 0, 0],    // list shorter than declared
            vec![0, 0, 2, 0, 0],    // entry length truncated
            vec![0, 0, 3, 0, 0, 9], // entry shorter than declared
            vec![0, 0, 0],          // empty list
        ] {
            let wire = records(
                CONTENT_TYPE_HANDSHAKE,
                &handshake_message(HANDSHAKE_CERTIFICATE, &body),
                64,
            );
            assert!(certificates_from_server_flight(&wire).is_err(), "{body:?}");
        }
    }

    #[test]
    fn normalizes_fragmented_handshake_messages_into_whole_records() {
        let server_hello = handshake_message(0x02, &[0x03, 0x03, 0x00]);
        let certificate = handshake_message(HANDSHAKE_CERTIFICATE, &certificate_body(&[b"der"]));
        let done = handshake_message(HANDSHAKE_SERVER_HELLO_DONE, &[]);
        let mut flight = server_hello.clone();
        flight.extend_from_slice(&certificate);
        flight.extend_from_slice(&done);
        // A truncated trailing message is dropped.
        flight.extend_from_slice(&[0x16, 0, 0, 9, 1]);

        let normalized = normalized_handshake_records(&records(CONTENT_TYPE_HANDSHAKE, &flight, 5))
            .expect("flight should normalize");

        assert_eq!(
            normalized,
            [server_hello, certificate, done]
                .iter()
                .flat_map(|message| records(CONTENT_TYPE_HANDSHAKE, message, usize::MAX))
                .collect::<Vec<_>>()
        );
        assert!(normalized_handshake_records(&records(CONTENT_TYPE_ALERT, &[2, 40], 16)).is_err());

        // A message too large for one record ends normalization.
        let oversized = handshake_message(0x0c, &vec![0u8; 70_000]);
        assert!(
            normalized_handshake_records(&records(CONTENT_TYPE_HANDSHAKE, &oversized, 16_384))
                .expect("oversized flight should normalize")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn fetches_the_chain_from_a_local_server_flight() {
        use tokio::io::AsyncReadExt;

        let mut flight = handshake_message(0x02, &[0x03, 0x03]);
        flight.extend(handshake_message(
            HANDSHAKE_CERTIFICATE,
            &certificate_body(&[b"leaf"]),
        ));
        flight.extend(handshake_message(HANDSHAKE_SERVER_HELLO_DONE, &[]));
        let wire = records(CONTENT_TYPE_HANDSHAKE, &flight, 1024);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener.local_addr().expect("local address").port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("client should connect");
            let mut hello = [0u8; 5];
            socket
                .read_exact(&mut hello)
                .await
                .expect("ClientHello header");
            assert_eq!(hello[0], CONTENT_TYPE_HANDSHAKE);
            socket.write_all(&wire).await.expect("flight written");
        });

        let chain = fetch_certificate_chain(
            &crate::utils::test_support::example_com_loopback_target(port),
            Some("example.com"),
            None,
            "example.com",
            false,
            Duration::from_secs(2),
        )
        .await
        .expect("chain should be fetched");
        server.await.expect("server task");

        assert_eq!(chain, vec![b"leaf".to_vec()]);
    }

    #[tokio::test]
    async fn reports_targets_without_addresses() {
        let target = Target {
            ip_addresses: Vec::new(),
            ..crate::utils::test_support::example_com_loopback_target(443)
        };

        assert!(
            fetch_certificate_chain(&target, None, None, "", false, Duration::from_secs(1))
                .await
                .is_err()
        );
    }

    /// TLS 1.2 ServerHello (ECDHE-RSA-AES128-GCM) carrying `extensions`.
    fn server_hello(extensions: &[u8]) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]);
        body.extend_from_slice(&[0x00, 0xc0, 0x2f, 0x00]);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(extensions);
        handshake_message(HANDSHAKE_SERVER_HELLO, &body)
    }

    #[test]
    fn sct_carriers_read_the_server_hello_extension_and_stapled_response() {
        use crate::certificates::ct::tests::{sct_extension, server_flight};
        let flight = server_flight(&sct_extension(&[0x00, 0x00]), Some(&[0x30, 0x00]));
        assert_eq!(
            sct_carriers(&flight).expect("flight should parse"),
            SctCarriers {
                tls_extension: Some(vec![0x00, 0x00]),
                ocsp_response: Some(vec![0x30, 0x00]),
            }
        );
        // Other extensions and handshake messages are skipped, and nothing
        // after ServerHelloDone is read.
        let mut flight = server_hello(&[0xff, 0x01, 0x00, 0x01, 0x00]);
        flight.extend(handshake_message(
            HANDSHAKE_CERTIFICATE,
            &certificate_body(&[b"leaf"]),
        ));
        flight.extend(handshake_message(HANDSHAKE_SERVER_HELLO_DONE, &[]));
        flight.extend(handshake_message(
            HANDSHAKE_CERTIFICATE_STATUS,
            &[0x01, 0x00, 0x00, 0x01, 0x30],
        ));
        assert_eq!(
            sct_carriers(&records(CONTENT_TYPE_HANDSHAKE, &flight, 64))
                .expect("flight should parse"),
            SctCarriers::default()
        );
    }

    #[test]
    fn sct_carriers_reject_flights_without_a_readable_server_hello_or_status() {
        let with_status = |body: &[u8]| {
            let mut flight = server_hello(&[]);
            flight.extend(handshake_message(HANDSHAKE_CERTIFICATE_STATUS, body));
            records(CONTENT_TYPE_HANDSHAKE, &flight, 64)
        };
        let done = handshake_message(HANDSHAKE_SERVER_HELLO_DONE, &[]);
        let truncated_hello = handshake_message(HANDSHAKE_SERVER_HELLO, &[0x03]);
        let huge_hello = handshake_message(HANDSHAKE_SERVER_HELLO, &vec![0u8; 0x1_0000]);
        for flight in [
            records(CONTENT_TYPE_HANDSHAKE, &done, 64),
            records(CONTENT_TYPE_HANDSHAKE, &truncated_hello, 64),
            records(CONTENT_TYPE_HANDSHAKE, &huge_hello, 0x4000),
            with_status(&[0x02, 0x00, 0x00, 0x00]),
            with_status(&[0x01, 0x00]),
            with_status(&[0x01, 0x00, 0x00, 0x05, 0x30]),
            vec![CONTENT_TYPE_ALERT, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28],
        ] {
            assert!(sct_carriers(&flight).is_err(), "{flight:02x?}");
        }
    }
}
