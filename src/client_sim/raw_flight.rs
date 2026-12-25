// Client simulation - reading the server's answer to a captured ClientHello

//! Reads what a server sends back to a client profile's captured ClientHello:
//! the ServerHello (protocol, cipher suite, ALPN, TLS 1.3 key-share group),
//! and for TLS 1.2 and older the Certificate and ServerKeyExchange messages
//! up to ServerHelloDone, or the alert or connection close that refuses it.
//! TLS 1.3 encrypts everything after the ServerHello, so reading stops there.

use super::profile_alpn::{Reader, parse_protocol_name_list};
use crate::constants::TLS_RECORD_HEADER_SIZE;
use crate::protocols::signatures::server_flight::{
    KeyExchangeParams, Tls12KeyExchangeGroup, key_exchange_group,
};
use tokio::io::{AsyncRead, AsyncReadExt};

const CONTENT_TYPE_ALERT: u8 = 21;
const CONTENT_TYPE_HANDSHAKE: u8 = 22;
const SERVER_HELLO: u8 = 2;
const CERTIFICATE: u8 = 11;
const SERVER_KEY_EXCHANGE: u8 = 12;
const SERVER_HELLO_DONE: u8 = 14;
const EXTENSION_ALPN: usize = 0x0010;
const EXTENSION_SUPPORTED_VERSIONS: usize = 0x002b;
const EXTENSION_KEY_SHARE: usize = 0x0033;
const TLS13: u16 = 0x0304;
/// Upper bound on buffered handshake bytes (certificate chains are the bulk).
const MAX_FLIGHT_BYTES: usize = 128 * 1024;

/// The server's answer to a captured ClientHello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RawFlight {
    /// The server agreed on parameters.
    Negotiated(NegotiatedFlight),
    /// The server refused the ClientHello with this alert description.
    Alert(u8),
    /// The server closed the connection without answering.
    Closed,
}

/// Parameters the server selected.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct NegotiatedFlight {
    pub(super) version: u16,
    pub(super) cipher: u16,
    pub(super) alpn: Option<Vec<u8>>,
    /// TLS 1.3 key_share group (the selected group of a HelloRetryRequest).
    pub(super) group: Option<u16>,
    /// TLS 1.2 ServerKeyExchange group; `None` for RSA key transport.
    pub(super) key_exchange: Option<Tls12KeyExchangeGroup>,
    /// Certificates, leaf first (empty in TLS 1.3, where they are encrypted).
    pub(super) certificates: Vec<Vec<u8>>,
}

pub(super) fn flight_error(details: impl std::fmt::Display) -> crate::TlsError {
    crate::TlsError::InvalidHandshake {
        details: format!("Unexpected server reply to the captured ClientHello: {details}"),
    }
}

/// Read records from `stream` until the server's flight is complete.
pub(super) async fn read_flight<S>(stream: &mut S) -> crate::Result<RawFlight>
where
    S: AsyncRead + Unpin,
{
    let mut handshake = Vec::new();
    let mut parser = FlightParser::default();
    loop {
        let mut header = [0u8; TLS_RECORD_HEADER_SIZE];
        if let Err(error) = stream.read_exact(&mut header).await {
            return closed_or_error(error, parser.flight.is_some());
        }
        let total_len = crate::protocols::tls_record::total_len(&header)
            .ok_or_else(|| flight_error("oversized TLS record"))?;
        let mut body = vec![0u8; total_len - TLS_RECORD_HEADER_SIZE];
        stream.read_exact(&mut body).await?;
        match header[0] {
            // A warning alert (unrecognized_name for the SNI) does not end
            // the handshake; clients carry on with the ServerHello.
            CONTENT_TYPE_ALERT if crate::protocols::tls_record::is_non_closing_warning(&body) => {}
            CONTENT_TYPE_ALERT => {
                return body
                    .get(1)
                    .map(|description| RawFlight::Alert(*description))
                    .ok_or_else(|| flight_error("truncated alert"));
            }
            CONTENT_TYPE_HANDSHAKE => {
                handshake.extend_from_slice(&body);
                if handshake.len() > MAX_FLIGHT_BYTES {
                    return Err(flight_error("handshake flight exceeds 128 KiB"));
                }
                if let Some(flight) = parser.advance(&handshake)? {
                    return Ok(RawFlight::Negotiated(flight));
                }
            }
            other => return Err(flight_error(format_args!("TLS record type {other}"))),
        }
    }
}

/// A connection closed before the ServerHello is the server refusing the
/// ClientHello; anything later is a transport failure. A reset is returned
/// as the error, for the caller to tell a connection limiter's reset from
/// the server's (see `crate::utils::backend_pacer`).
fn closed_or_error(error: std::io::Error, server_hello_seen: bool) -> crate::Result<RawFlight> {
    if error.kind() == std::io::ErrorKind::UnexpectedEof && !server_hello_seen {
        return Ok(RawFlight::Closed);
    }
    Err(error.into())
}

#[derive(Default)]
struct FlightParser {
    offset: usize,
    flight: Option<NegotiatedFlight>,
}

impl FlightParser {
    /// Consume the complete handshake messages buffered so far; the finished
    /// flight once it ends.
    fn advance(&mut self, handshake: &[u8]) -> crate::Result<Option<NegotiatedFlight>> {
        while let Some(header) = handshake.get(self.offset..self.offset + 4) {
            let length =
                usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3]);
            let start = self.offset + 4;
            let Some(body) = handshake.get(start..start + length) else {
                return Ok(None);
            };
            self.offset = start + length;
            if let Some(flight) = self.message(header[0], body)? {
                return Ok(Some(flight));
            }
        }
        Ok(None)
    }

    fn message(&mut self, kind: u8, body: &[u8]) -> crate::Result<Option<NegotiatedFlight>> {
        let Some(flight) = self.flight.as_mut() else {
            if kind != SERVER_HELLO {
                return Err(flight_error(format_args!(
                    "handshake message {kind} before the ServerHello"
                )));
            }
            let flight =
                parse_server_hello(body).ok_or_else(|| flight_error("malformed ServerHello"))?;
            if flight.version == TLS13 {
                return Ok(Some(flight));
            }
            self.flight = Some(flight);
            return Ok(None);
        };
        match kind {
            CERTIFICATE => {
                flight.certificates = parse_certificates(body)
                    .ok_or_else(|| flight_error("malformed Certificate"))?;
            }
            SERVER_KEY_EXCHANGE => match KeyExchangeParams::of_suite(flight.cipher)? {
                KeyExchangeParams::Unknown => {
                    return Err(flight_error(format_args!(
                        "unknown cipher suite 0x{:04X}",
                        flight.cipher
                    )));
                }
                // RSA export, PSK and SRP key exchanges carry no (EC)DH group.
                KeyExchangeParams::Other => {}
                params => {
                    flight.key_exchange = Some(
                        key_exchange_group(body, params)
                            .ok_or_else(|| flight_error("malformed ServerKeyExchange"))?,
                    );
                }
            },
            SERVER_HELLO_DONE => return Ok(self.flight.take()),
            // CertificateStatus, CertificateRequest: nothing to report.
            _ => {}
        }
        Ok(None)
    }
}

fn u16_value(value: usize) -> Option<u16> {
    u16::try_from(value).ok()
}

fn parse_server_hello(body: &[u8]) -> Option<NegotiatedFlight> {
    let mut reader = Reader { bytes: body };
    let legacy_version = u16_value(reader.u16()?)?;
    reader.take(32)?;
    reader.vec_u8()?;
    let cipher = u16_value(reader.u16()?)?;
    reader.u8()?;
    let mut flight = NegotiatedFlight {
        version: legacy_version,
        cipher,
        ..NegotiatedFlight::default()
    };
    if reader.bytes.is_empty() {
        return Some(flight);
    }
    let mut extensions = Reader {
        bytes: reader.vec_u16()?,
    };
    while !extensions.bytes.is_empty() {
        let extension_type = extensions.u16()?;
        let mut body = Reader {
            bytes: extensions.vec_u16()?,
        };
        match extension_type {
            EXTENSION_SUPPORTED_VERSIONS => flight.version = u16_value(body.u16()?)?,
            EXTENSION_KEY_SHARE => flight.group = Some(u16_value(body.u16()?)?),
            EXTENSION_ALPN => {
                flight.alpn = parse_protocol_name_list(body.bytes)?.into_iter().next();
            }
            _ => {}
        }
    }
    Some(flight)
}

fn u24(reader: &mut Reader<'_>) -> Option<usize> {
    reader
        .take(3)
        .map(|b| usize::from(b[0]) << 16 | usize::from(b[1]) << 8 | usize::from(b[2]))
}

/// TLS 1.2 Certificate message: a 24-bit list of 24-bit-length DER certificates.
fn parse_certificates(body: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut message = Reader { bytes: body };
    let list_len = u24(&mut message)?;
    let mut list = Reader {
        bytes: message.take(list_len)?,
    };
    let mut certificates = Vec::new();
    while !list.bytes.is_empty() {
        let len = u24(&mut list)?;
        certificates.push(list.take(len)?.to_vec());
    }
    Some(certificates)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub(in crate::client_sim) fn handshake_message(kind: u8, body: &[u8]) -> Vec<u8> {
        let len = body.len();
        let mut message = vec![kind, (len >> 16) as u8, (len >> 8) as u8, len as u8];
        message.extend_from_slice(body);
        message
    }

    pub(in crate::client_sim) fn record(content_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut record = vec![content_type, 0x03, 0x03];
        record.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        record.extend_from_slice(payload);
        record
    }

    /// ServerHello body selecting `version`/`cipher` with `extensions`
    /// (type, body) pairs.
    pub(in crate::client_sim) fn server_hello(
        version: u16,
        cipher: u16,
        extensions: &[(u16, &[u8])],
    ) -> Vec<u8> {
        let mut body = version.to_be_bytes().to_vec();
        body.extend_from_slice(&[7u8; 32]);
        body.push(0);
        body.extend_from_slice(&cipher.to_be_bytes());
        body.push(0);
        if !extensions.is_empty() {
            let mut block = Vec::new();
            for (kind, ext) in extensions {
                block.extend_from_slice(&kind.to_be_bytes());
                block.extend_from_slice(&(ext.len() as u16).to_be_bytes());
                block.extend_from_slice(ext);
            }
            body.extend_from_slice(&(block.len() as u16).to_be_bytes());
            body.extend_from_slice(&block);
        }
        handshake_message(SERVER_HELLO, &body)
    }

    pub(in crate::client_sim) fn certificate_message(certificates: &[&[u8]]) -> Vec<u8> {
        let mut list = Vec::new();
        for der in certificates {
            list.extend_from_slice(&(der.len() as u32).to_be_bytes()[1..]);
            list.extend_from_slice(der);
        }
        let mut body = (list.len() as u32).to_be_bytes()[1..].to_vec();
        body.extend_from_slice(&list);
        handshake_message(CERTIFICATE, &body)
    }

    /// DHE ServerKeyExchange with a `bits`-bit prime (generator 2, dummy Ys
    /// and signature).
    pub(in crate::client_sim) fn dhe_key_exchange(bits: usize) -> Vec<u8> {
        let mut prime = vec![0xab; bits / 8];
        prime[0] = 0x80;
        let mut body = (prime.len() as u16).to_be_bytes().to_vec();
        body.extend_from_slice(&prime);
        body.extend_from_slice(&[0x00, 0x01, 0x02, 0x00, 0x01, 0x05]);
        body.extend_from_slice(&[0x04, 0x01, 0x00, 0x01, 0xff]);
        handshake_message(SERVER_KEY_EXCHANGE, &body)
    }

    pub(in crate::client_sim) fn server_hello_done() -> Vec<u8> {
        handshake_message(SERVER_HELLO_DONE, &[])
    }

    async fn read(bytes: Vec<u8>) -> crate::Result<RawFlight> {
        read_flight(&mut bytes.as_slice()).await
    }

    #[tokio::test]
    async fn dhe_flight_split_across_records_reports_prime_and_certificates() {
        let mut flight = server_hello(0x0303, 0x009e, &[(0x0010, &[0, 3, 2, b'h', b'2'])]);
        flight.extend(certificate_message(&[b"leaf", b"ca"]));
        flight.extend(handshake_message(22, &[1, 2]));
        flight.extend(dhe_key_exchange(1024));
        flight.extend(server_hello_done());
        let (first, second) = flight.split_at(60);
        let mut bytes = record(CONTENT_TYPE_HANDSHAKE, first);
        bytes.extend(record(CONTENT_TYPE_HANDSHAKE, second));

        let RawFlight::Negotiated(flight) = read(bytes).await.expect("flight") else {
            panic!("negotiated flight expected");
        };
        assert_eq!(flight.version, 0x0303);
        assert_eq!(flight.cipher, 0x009e);
        assert_eq!(flight.alpn.as_deref(), Some(&b"h2"[..]));
        assert_eq!(flight.certificates, vec![b"leaf".to_vec(), b"ca".to_vec()]);
        assert_eq!(
            flight.key_exchange,
            Some(Tls12KeyExchangeGroup::FiniteField {
                bits: 1024,
                rfc7919: false
            })
        );
    }

    #[tokio::test]
    async fn tls13_server_hello_ends_the_flight() {
        let hello = server_hello(
            0x0303,
            0x1301,
            &[
                (0x002b, &[0x03, 0x04]),
                (0x0033, &[0x01, 0x00, 0x00]),
                (0xff01, &[0]),
            ],
        );
        let RawFlight::Negotiated(flight) = read(record(CONTENT_TYPE_HANDSHAKE, &hello))
            .await
            .expect("flight")
        else {
            panic!("negotiated flight expected");
        };
        assert_eq!((flight.version, flight.group), (0x0304, Some(0x0100)));
        assert!(flight.certificates.is_empty());
    }

    #[tokio::test]
    async fn ecdhe_and_rsa_flights_without_extensions() {
        let ske = handshake_message(SERVER_KEY_EXCHANGE, &[3, 0x00, 0x17, 1, 4]);
        let mut flight = server_hello(0x0303, 0xc02f, &[]);
        flight.extend(ske);
        flight.extend(server_hello_done());
        let RawFlight::Negotiated(ecdhe) = read(record(CONTENT_TYPE_HANDSHAKE, &flight))
            .await
            .expect("flight")
        else {
            panic!("negotiated flight expected");
        };
        assert_eq!(
            ecdhe.key_exchange,
            Some(Tls12KeyExchangeGroup::NamedCurve(0x0017))
        );

        let mut flight = server_hello(0x0301, 0x002f, &[]);
        flight.extend(server_hello_done());
        let RawFlight::Negotiated(rsa) = read(record(CONTENT_TYPE_HANDSHAKE, &flight))
            .await
            .expect("flight")
        else {
            panic!("negotiated flight expected");
        };
        assert_eq!((rsa.version, rsa.key_exchange), (0x0301, None));
    }

    #[tokio::test]
    async fn psk_and_rsa_export_key_exchanges_report_their_real_group() {
        let negotiated = |cipher: u16, ske: &[u8]| {
            let mut flight = server_hello(0x0303, cipher, &[]);
            flight.extend(handshake_message(SERVER_KEY_EXCHANGE, ske));
            flight.extend(server_hello_done());
            record(CONTENT_TYPE_HANDSHAKE, &flight)
        };
        // ECDHE_PSK: the psk_identity_hint precedes ServerECDHParams.
        let RawFlight::Negotiated(psk) =
            read(negotiated(0xc035, &[0, 2, b'i', b'd', 3, 0x00, 0x1d, 1, 4]))
                .await
                .expect("flight")
        else {
            panic!("negotiated flight expected");
        };
        assert_eq!(
            psk.key_exchange,
            Some(Tls12KeyExchangeGroup::NamedCurve(0x001d))
        );
        // An RSA export ServerKeyExchange carries a temporary RSA key, which
        // is no (EC)DH group.
        let RawFlight::Negotiated(export) = read(negotiated(
            0x0062,
            &[0, 2, 0x80, 0x01, 0, 1, 3, 1, 1, 0, 1, 0],
        ))
        .await
        .expect("flight") else {
            panic!("negotiated flight expected");
        };
        assert_eq!(export.key_exchange, None);
    }

    #[tokio::test]
    async fn a_warning_alert_before_the_server_hello_does_not_refuse_the_hello() {
        // Regression: a warning unrecognized_name alert ahead of the
        // ServerHello (Apache without a matching ServerName) was read as the
        // server refusing the client's hello.
        let mut flight = server_hello(0x0303, 0x009e, &[]);
        flight.extend(server_hello_done());
        let mut bytes = record(CONTENT_TYPE_ALERT, &[1, 112]);
        bytes.extend(record(CONTENT_TYPE_HANDSHAKE, &flight));

        let RawFlight::Negotiated(flight) = read(bytes).await.expect("flight") else {
            panic!("negotiated flight expected");
        };
        assert_eq!(flight.cipher, 0x009e);
    }

    #[tokio::test]
    async fn alerts_and_closes_refuse_the_hello() {
        assert_eq!(
            read(record(CONTENT_TYPE_ALERT, &[2, 40])).await.unwrap(),
            RawFlight::Alert(40)
        );
        assert_eq!(read(Vec::new()).await.unwrap(), RawFlight::Closed);
        assert!(read(record(CONTENT_TYPE_ALERT, &[2])).await.is_err());
        // A close after the ServerHello is a transport failure.
        let hello = server_hello(0x0303, 0x009e, &[]);
        assert!(read(record(CONTENT_TYPE_HANDSHAKE, &hello)).await.is_err());
        assert!(closed_or_error(std::io::ErrorKind::TimedOut.into(), false).is_err());
    }

    #[tokio::test]
    async fn malformed_flights_are_errors() {
        let cases: Vec<Vec<u8>> = vec![
            vec![0x16, 0x03, 0x03, 0xff, 0xff],
            record(23, &[0]),
            record(CONTENT_TYPE_HANDSHAKE, &server_hello_done()),
            record(
                CONTENT_TYPE_HANDSHAKE,
                &handshake_message(SERVER_HELLO, &[3]),
            ),
            record(
                CONTENT_TYPE_HANDSHAKE,
                &[
                    server_hello(0x0303, 0x009e, &[]),
                    handshake_message(CERTIFICATE, &[0, 0, 9]),
                ]
                .concat(),
            ),
            record(
                CONTENT_TYPE_HANDSHAKE,
                &[
                    server_hello(0x0303, 0x009e, &[]),
                    handshake_message(SERVER_KEY_EXCHANGE, &[0]),
                ]
                .concat(),
            ),
            record(
                CONTENT_TYPE_HANDSHAKE,
                &[server_hello(0x0303, 0x0a0a, &[]), dhe_key_exchange(1024)].concat(),
            ),
        ];
        for bytes in cases {
            assert!(read(bytes.clone()).await.is_err(), "{bytes:02x?}");
        }
        let oversized = vec![record(CONTENT_TYPE_HANDSHAKE, &[0u8; 16_000]); 9].concat();
        let mut flight = record(CONTENT_TYPE_HANDSHAKE, &server_hello(0x0303, 0x009e, &[]));
        flight.extend(oversized);
        let error = read(flight).await.expect_err("oversized flight");
        assert!(error.to_string().contains("128 KiB"), "{error}");
    }

    #[test]
    fn certificate_list_entries_are_bounds_checked() {
        assert_eq!(parse_certificates(&[0, 0, 4, 0, 0, 9, 1]), None);
        assert_eq!(parse_certificates(&[0, 0, 0]), Some(Vec::new()));
    }
}
