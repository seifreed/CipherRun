//! Reading the server's TLS 1.2 handshake flight up to the ServerKeyExchange
//! so the signature scheme the server actually used can be compared with the
//! single scheme a probe offered, and the (EC)DHE group it selected can be
//! reported (RFC 8422 §5.4 ServerECDHParams, RFC 5246 §7.4.3 ServerDHParams).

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

/// The ServerKeyExchange of a TLS 1.2 flight, or why there is none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyExchangeFlight {
    /// ServerKeyExchange body after a ServerHello that selected `suite`,
    /// whose key exchange carries `params`.
    KeyExchange {
        suite: u16,
        params: KeyExchangeParams,
        body: Vec<u8>,
    },
    /// ServerHelloDone arrived without a ServerKeyExchange (RSA key transport).
    NoKeyExchange,
    /// The server refused the ClientHello with an alert carrying this
    /// description (`None` when the alert record is cut short).
    Alert(Option<u8>),
    /// The flight ended, or could not be parsed, first.
    Undetermined,
}

/// The ephemeral group a TLS 1.2 ServerKeyExchange carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tls12KeyExchangeGroup {
    /// ECDHE named curve (ECCurveType named_curve = 3).
    NamedCurve(u16),
    /// ECDHE explicit prime or char2 curve parameters (deprecated).
    ExplicitCurve,
    /// Finite-field DHE: prime size in bits, and whether the prime is one of
    /// the RFC 7919 ffdhe primes.
    FiniteField { bits: usize, rfc7919: bool },
}

/// Read TLS records until the ServerKeyExchange signature scheme is known.
pub(super) async fn read_server_flight<S>(stream: &mut S) -> ServerFlight
where
    S: AsyncRead + Unpin,
{
    match read_key_exchange(stream).await {
        KeyExchangeFlight::KeyExchange { params, body, .. } => ske_signature_scheme(&body, params)
            .map_or(ServerFlight::Undetermined, ServerFlight::Signed),
        KeyExchangeFlight::Alert(_) => ServerFlight::Alert,
        KeyExchangeFlight::NoKeyExchange | KeyExchangeFlight::Undetermined => {
            ServerFlight::Undetermined
        }
    }
}

/// Read TLS records (starting at the ServerHello record) until the
/// ServerKeyExchange is complete. Records split across reads and several
/// handshake messages per record are handled; at most 128 KiB is read.
pub(crate) async fn read_key_exchange<S>(stream: &mut S) -> KeyExchangeFlight
where
    S: AsyncRead + Unpin,
{
    let mut handshake = Vec::new();
    let mut seen_handshake_record = false;

    while handshake.len() <= MAX_FLIGHT_BYTES {
        let mut header = [0u8; TLS_RECORD_HEADER_SIZE];
        if stream.read_exact(&mut header).await.is_err() {
            return KeyExchangeFlight::Undetermined;
        }
        let Some(total_len) = crate::protocols::tls_record::total_len(&header) else {
            return KeyExchangeFlight::Undetermined;
        };
        let mut body = vec![0u8; total_len - TLS_RECORD_HEADER_SIZE];
        if stream.read_exact(&mut body).await.is_err() {
            return KeyExchangeFlight::Undetermined;
        }

        match header[0] {
            // A warning alert (unrecognized_name for the SNI) may precede
            // the ServerHello without ending the handshake.
            CONTENT_TYPE_ALERT
                if !seen_handshake_record
                    && crate::protocols::tls_record::is_non_closing_warning(&body) => {}
            CONTENT_TYPE_ALERT if !seen_handshake_record => {
                return KeyExchangeFlight::Alert(body.get(1).copied());
            }
            CONTENT_TYPE_HANDSHAKE => {
                seen_handshake_record = true;
                handshake.extend_from_slice(&body);
                if let Some(flight) = scan_handshake_messages(&handshake) {
                    return flight;
                }
            }
            _ => return KeyExchangeFlight::Undetermined,
        }
    }

    KeyExchangeFlight::Undetermined
}

/// Walk the complete handshake messages buffered so far. Returns `None` when
/// more records are needed.
fn scan_handshake_messages(handshake: &[u8]) -> Option<KeyExchangeFlight> {
    let mut offset = 0;
    let mut selected = None;

    while let Some(header) = handshake.get(offset..offset + 4) {
        let length =
            usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3]);
        let body = handshake.get(offset + 4..offset + 4 + length)?;

        match header[0] {
            HANDSHAKE_SERVER_HELLO => match server_hello_suite(body) {
                Some(suite) => selected = Some(suite),
                None => return Some(KeyExchangeFlight::Undetermined),
            },
            HANDSHAKE_SERVER_KEY_EXCHANGE => {
                return Some(
                    selected
                        .and_then(|suite| server_key_exchange(suite, body))
                        .unwrap_or(KeyExchangeFlight::Undetermined),
                );
            }
            HANDSHAKE_SERVER_HELLO_DONE if selected.is_some() => {
                return Some(KeyExchangeFlight::NoKeyExchange);
            }
            HANDSHAKE_SERVER_HELLO_DONE => return Some(KeyExchangeFlight::Undetermined),
            _ => {}
        }
        offset += 4 + length;
    }

    None
}

/// The ServerKeyExchange of a flight whose ServerHello selected `suite`;
/// `None` (after logging) when the cipher database cannot be loaded.
fn server_key_exchange(suite: u16, body: &[u8]) -> Option<KeyExchangeFlight> {
    let params = KeyExchangeParams::of_suite(suite)
        .inspect_err(log_cipher_db_error)
        .ok()?;
    Some(KeyExchangeFlight::KeyExchange {
        suite,
        params,
        body: body.to_vec(),
    })
}

fn log_cipher_db_error(error: &crate::TlsError) {
    #[rustfmt::skip]
    tracing::warn!(event_name = "tls12.server_flight.cipher_db_unavailable", error = %error, outcome = "undetermined", "Cipher database unavailable; the ServerKeyExchange layout is unknown");
}

/// The cipher suite a ServerHello body selected.
fn server_hello_suite(body: &[u8]) -> Option<u16> {
    let session_id_len = usize::from(*body.get(34)?);
    let cipher = body.get(35 + session_id_len..37 + session_id_len)?;
    Some(u16::from_be_bytes([cipher[0], cipher[1]]))
}

/// How the ServerKeyExchange of a TLS 1.2 suite carries its ephemeral key,
/// read from the cipher database's key-exchange column so every flight
/// reader classifies suites from the same table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyExchangeParams {
    /// ServerECDHParams: ECDHE and anonymous ECDH (RFC 8422 §5.4).
    Ecdh,
    /// ServerDHParams: DHE and anonymous DH (RFC 5246 §7.4.3).
    FiniteField,
    /// An unsigned psk_identity_hint, then ServerECDHParams: ECDHE_PSK
    /// (RFC 5489 §2, RFC 8442).
    PskEcdh,
    /// An unsigned psk_identity_hint, then ServerDHParams: DHE_PSK
    /// (RFC 4279 §3).
    PskFiniteField,
    /// No ephemeral (EC)DH parameters: RSA export, PSK, RSA_PSK, SRP, GOST.
    Other,
    /// A suite the cipher database does not list.
    Unknown,
}

impl KeyExchangeParams {
    /// The parameters a ServerKeyExchange of `suite` carries.
    pub(crate) fn of_suite(suite: u16) -> crate::Result<Self> {
        Ok(crate::data::cipher_mapping::cipher_db()?
            .get_by_hexcode_ref(&format!("{suite:04x}"))
            .map_or(Self::Unknown, |cipher| {
                Self::of_key_exchange(&cipher.key_exchange)
            }))
    }

    /// Parameters for a cipher database `Kx=` value (OpenSSL's naming).
    fn of_key_exchange(kx: &str) -> Self {
        match kx {
            "ECDH" => Self::Ecdh,
            "DH" | "DH(512)" | "DH(1024)" => Self::FiniteField,
            "ECDHEPSK" => Self::PskEcdh,
            "DHEPSK" => Self::PskFiniteField,
            _ => Self::Other,
        }
    }

    /// Whether the parameters are elliptic-curve ones.
    fn is_ecdh(self) -> bool {
        matches!(self, Self::Ecdh | Self::PskEcdh)
    }

    /// The (EC)DH parameters of a ServerKeyExchange body, after the
    /// psk_identity_hint<0..2^16-1> of the PSK variants; `None` when there
    /// are none or the hint is truncated.
    fn params(self, body: &[u8]) -> Option<&[u8]> {
        match self {
            Self::Ecdh | Self::FiniteField => Some(body),
            Self::PskEcdh | Self::PskFiniteField => {
                let hint = usize::from(u16::from_be_bytes([*body.first()?, *body.get(1)?]));
                body.get(2 + hint..)
            }
            Self::Other | Self::Unknown => None,
        }
    }
}

/// Extract the TLS 1.2 SignatureAndHashAlgorithm of a ServerKeyExchange.
/// PSK key exchanges are not signed (RFC 4279 §3, RFC 5489 §2).
fn ske_signature_scheme(body: &[u8], params: KeyExchangeParams) -> Option<u16> {
    let params_len = match params {
        // curve_type(1) named_curve(2) public_key<1..2^8-1>
        KeyExchangeParams::Ecdh => 4 + usize::from(*body.get(3)?),
        // dh_p, dh_g, dh_Ys: three <1..2^16-1> vectors
        KeyExchangeParams::FiniteField => {
            let mut offset = 0;
            for _ in 0..3 {
                let len = body.get(offset..offset + 2)?;
                offset += 2 + usize::from(u16::from_be_bytes([len[0], len[1]]));
            }
            offset
        }
        KeyExchangeParams::PskEcdh
        | KeyExchangeParams::PskFiniteField
        | KeyExchangeParams::Other
        | KeyExchangeParams::Unknown => return None,
    };
    let scheme = body.get(params_len..params_len + 2)?;
    Some(u16::from_be_bytes([scheme[0], scheme[1]]))
}

/// Leading bytes shared by every RFC 7919 ffdhe prime: 64 one bits, then
/// the start of the base-e digits (RFC 3526 MODP primes use pi instead).
const FFDHE_PREFIX: [u8; 16] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xad, 0xf8, 0x54, 0x58, 0xa2, 0xbb, 0x4a, 0x9a,
];
const FFDHE_SIZES: [usize; 5] = [2048, 3072, 4096, 6144, 8192];

/// The group in a ServerKeyExchange body; `None` when it is truncated.
pub(crate) fn key_exchange_group(
    body: &[u8],
    params: KeyExchangeParams,
) -> Option<Tls12KeyExchangeGroup> {
    let ecdhe = params.is_ecdh();
    let body = params.params(body)?;
    if ecdhe {
        return match *body.first()? {
            3 => Some(Tls12KeyExchangeGroup::NamedCurve(u16::from_be_bytes([
                *body.get(1)?,
                *body.get(2)?,
            ]))),
            _ => Some(Tls12KeyExchangeGroup::ExplicitCurve),
        };
    }
    let len = usize::from(u16::from_be_bytes([*body.first()?, *body.get(1)?]));
    finite_field_group(body.get(2..2 + len)?)
}

/// Size of a DHE prime (big-endian bytes) and whether it is an RFC 7919
/// ffdhe prime; `None` when the prime is zero.
pub(crate) fn finite_field_group(prime: &[u8]) -> Option<Tls12KeyExchangeGroup> {
    let significant = prime.iter().position(|byte| *byte != 0)?;
    let prime = &prime[significant..];
    let bits = prime.len() * 8 - prime[0].leading_zeros() as usize;
    let rfc7919 = prime.starts_with(&FFDHE_PREFIX)
        && prime.ends_with(&[0xff; 8])
        && FFDHE_SIZES.contains(&bits);
    Some(Tls12KeyExchangeGroup::FiniteField { bits, rfc7919 })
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

        // DHE suites in the 0xC0xx range (DHE-RSA-AES128-CCM, ARIA and
        // Camellia GCM) carry ServerDHParams, not ServerECDHParams.
        for dhe in [0xc09e, 0xc052, 0xc07c] {
            let mut ccm = server_hello(dhe);
            ccm.extend_from_slice(&dhe_ske(0x0401));
            assert_eq!(
                read(record(CONTENT_TYPE_HANDSHAKE, &ccm)).await,
                ServerFlight::Signed(0x0401)
            );
        }

        let mut chacha = server_hello(0xcca9);
        chacha.extend_from_slice(&ecdhe_ske(0x0403));
        assert_eq!(
            read(record(CONTENT_TYPE_HANDSHAKE, &chacha)).await,
            ServerFlight::Signed(0x0403)
        );
    }

    #[tokio::test]
    async fn a_warning_alert_before_the_server_hello_is_skipped() {
        // Regression: a warning unrecognized_name alert ahead of the
        // ServerHello (`openssl s_server -servername other`) was read as a
        // refusal, so the common DH prime check and the signature, group and
        // PQC probes reported the server as refusing them.
        let mut flight = record(CONTENT_TYPE_ALERT, &[1, 112]);
        let mut hello = server_hello(0xc02f);
        hello.extend_from_slice(&ecdhe_ske(0x0804));
        flight.extend_from_slice(&record(CONTENT_TYPE_HANDSHAKE, &hello));
        assert_eq!(read(flight).await, ServerFlight::Signed(0x0804));
        // close_notify still ends the flight.
        assert_eq!(
            read(record(CONTENT_TYPE_ALERT, &[1, 0])).await,
            ServerFlight::Alert
        );
    }

    #[tokio::test]
    async fn alerts_and_incomplete_flights_are_classified() {
        assert_eq!(
            read(record(CONTENT_TYPE_ALERT, &[2, 40])).await,
            ServerFlight::Alert
        );
        assert_eq!(read(Vec::new()).await, ServerFlight::Undetermined);
        // The alert description is kept for callers that tell refusals apart.
        assert_eq!(
            read_key_exchange(&mut record(CONTENT_TYPE_ALERT, &[2, 40]).as_slice()).await,
            KeyExchangeFlight::Alert(Some(40))
        );
        assert_eq!(
            read_key_exchange(&mut record(CONTENT_TYPE_ALERT, &[2]).as_slice()).await,
            KeyExchangeFlight::Alert(None)
        );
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
    async fn key_exchange_reader_distinguishes_rsa_key_transport() {
        let mut rsa = server_hello(0x009c);
        rsa.extend_from_slice(&handshake_message(HANDSHAKE_SERVER_HELLO_DONE, &[]));
        let rsa = record(CONTENT_TYPE_HANDSHAKE, &rsa);
        assert_eq!(
            read_key_exchange(&mut rsa.as_slice()).await,
            KeyExchangeFlight::NoKeyExchange
        );
        let done_first = record(
            CONTENT_TYPE_HANDSHAKE,
            &handshake_message(HANDSHAKE_SERVER_HELLO_DONE, &[]),
        );
        assert_eq!(
            read_key_exchange(&mut done_first.as_slice()).await,
            KeyExchangeFlight::Undetermined
        );
        let flight = ecdhe_flight(0x0401);
        let KeyExchangeFlight::KeyExchange {
            suite,
            params,
            body,
        } = read_key_exchange(&mut flight.as_slice()).await
        else {
            panic!("ServerKeyExchange expected");
        };
        assert_eq!(suite, 0xc02f);
        assert_eq!(params, KeyExchangeParams::Ecdh);
        assert_eq!(
            key_exchange_group(&body, params),
            Some(Tls12KeyExchangeGroup::NamedCurve(0x0017))
        );
        assert_eq!(
            key_exchange_group(&[0, 2, 0, 0], KeyExchangeParams::FiniteField),
            None
        );
    }

    /// The ServerKeyExchange of `suite` read from a one-record flight.
    async fn key_exchange_of(suite: u16, ske_body: &[u8]) -> KeyExchangeFlight {
        let mut flight = server_hello(suite);
        flight.extend_from_slice(&handshake_message(HANDSHAKE_SERVER_KEY_EXCHANGE, ske_body));
        read_key_exchange(&mut record(CONTENT_TYPE_HANDSHAKE, &flight).as_slice()).await
    }

    #[tokio::test]
    async fn psk_key_exchanges_skip_the_identity_hint_and_are_unsigned() {
        // ECDHE_PSK (RFC 5489, 8442): psk_identity_hint "id", then
        // ServerECDHParams for secp256r1, and no signature.
        let ecdhe_psk = [0x00, 0x02, b'i', b'd', 0x03, 0x00, 0x17, 0x01, 0x04];
        for suite in [0xc035, 0xc070, 0xc09a, 0xccac, 0xd001, 0xd005] {
            let KeyExchangeFlight::KeyExchange { params, body, .. } =
                key_exchange_of(suite, &ecdhe_psk).await
            else {
                panic!("ServerKeyExchange expected for 0x{suite:04x}");
            };
            assert_eq!(params, KeyExchangeParams::PskEcdh, "0x{suite:04x}");
            assert_eq!(
                key_exchange_group(&body, params),
                Some(Tls12KeyExchangeGroup::NamedCurve(0x0017)),
                "0x{suite:04x}"
            );
        }
        // DHE_PSK (RFC 4279): an empty hint, then ServerDHParams.
        let mut dhe_psk = vec![0x00, 0x00, 0x00, 0x02, 0x80, 0x01];
        dhe_psk.extend_from_slice(&[0x00, 0x01, 0x02, 0x00, 0x01, 0x05]);
        let KeyExchangeFlight::KeyExchange { params, body, .. } =
            key_exchange_of(0x00aa, &dhe_psk).await
        else {
            panic!("ServerKeyExchange expected");
        };
        assert_eq!(params, KeyExchangeParams::PskFiniteField);
        assert_eq!(
            key_exchange_group(&body, params),
            Some(Tls12KeyExchangeGroup::FiniteField {
                bits: 16,
                rfc7919: false
            })
        );
        // PSK key exchanges carry no signature scheme, and a truncated hint
        // carries no group.
        let flight = [server_hello(0xc035), {
            handshake_message(HANDSHAKE_SERVER_KEY_EXCHANGE, &ecdhe_psk)
        }]
        .concat();
        assert_eq!(
            read(record(CONTENT_TYPE_HANDSHAKE, &flight)).await,
            ServerFlight::Undetermined
        );
        assert_eq!(
            key_exchange_group(&[0x00], KeyExchangeParams::PskEcdh),
            None
        );
        assert_eq!(
            key_exchange_group(&[0x00, 0x05, 1], KeyExchangeParams::PskEcdh),
            None
        );
    }

    #[test]
    fn an_unavailable_cipher_database_is_logged() {
        #[derive(Clone, Default)]
        struct Buffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("buffer").extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(move || writer.clone())
            .with_max_level(tracing::Level::WARN)
            .finish();
        crate::test_tracing::with_subscriber(subscriber, || {
            log_cipher_db_error(&crate::TlsError::Other("embedded data".to_string()));
        });
        let logs = String::from_utf8(buffer.0.lock().expect("buffer").clone()).expect("utf-8");
        assert!(
            logs.contains("\"event_name\":\"tls12.server_flight.cipher_db_unavailable\""),
            "{logs}"
        );
        assert!(logs.contains("\"level\":\"WARN\""), "{logs}");
    }

    #[test]
    fn suites_without_ephemeral_parameters_are_told_apart() {
        for (suite, params) in [
            (0xc02f, KeyExchangeParams::Ecdh),
            (0xc015, KeyExchangeParams::Ecdh),
            (0x009e, KeyExchangeParams::FiniteField),
            (0x0014, KeyExchangeParams::FiniteField),
            (0x0063, KeyExchangeParams::FiniteField),
            (0xc09e, KeyExchangeParams::FiniteField),
            (0x0062, KeyExchangeParams::Other),
            (0x008c, KeyExchangeParams::Other),
            (0xc01d, KeyExchangeParams::Other),
            (0x0a0a, KeyExchangeParams::Unknown),
        ] {
            assert_eq!(
                KeyExchangeParams::of_suite(suite).expect("cipher database"),
                params,
                "0x{suite:04x}"
            );
        }
        // An RSA export ServerKeyExchange holds an RSA modulus, not a DH prime.
        assert_eq!(
            key_exchange_group(&[0x00, 0x02, 0x80, 0x01], KeyExchangeParams::Other),
            None
        );
        assert_eq!(
            ske_signature_scheme(&[0x00, 0x00, 0x04, 0x01], KeyExchangeParams::Other),
            None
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
