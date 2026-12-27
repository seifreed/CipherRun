//! DH group measurement over a raw handshake offering every DHE suite.
//!
//! The weak-DH probe negotiates DHE through the vendored OpenSSL, which cannot
//! offer 3DES, DES, SEED, RC4 or export suites, nor speak SSL 3.0. A server
//! whose only DHE suites are such legacy suites (for example
//! `EDH-RSA-DES-CBC3-SHA` with a 512-bit group), or that only speaks SSL 3.0
//! (it answers the TLS 1.2 offer with an SSL 3.0 ServerHello, which the local
//! OpenSSL refuses), therefore left that probe without a measurement. Offering
//! the suites by wire ID and reading the DH prime from the ServerKeyExchange,
//! whose ServerDHParams are the same in SSL 3.0 and TLS 1.0-1.2, measures the
//! group without completing the handshake.

use crate::Result;
use crate::constants::{
    CONTENT_TYPE_ALERT, CONTENT_TYPE_HANDSHAKE, HANDSHAKE_TYPE_SERVER_HELLO,
    HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE,
};
use crate::protocols::Protocol;
use crate::protocols::handshake::ClientHelloBuilder;
use crate::protocols::intolerance::DHE_SUITES;

/// TLS 1.2 ClientHello offering only finite-field DHE suites, legacy and
/// export ones included.
pub(super) fn client_hello(sni_hostname: Option<&str>) -> Result<Vec<u8>> {
    let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
    builder.add_ciphers(DHE_SUITES);
    builder.build_with_defaults(sni_hostname)
}

/// What a server flight answering the DHE-only offer shows.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct DheFlight {
    /// The cipher suite the ServerHello selected.
    pub(super) suite: Option<u16>,
    /// Bit length of the DH prime `p` of the ServerKeyExchange, `None` when
    /// the flight holds no complete ServerKeyExchange.
    pub(super) dh_bits: Option<u32>,
    /// The DH prime is a known common prime of 1024 bits or less.
    pub(super) common_prime: bool,
    /// The server answered with an alert record: it refused the offer.
    pub(super) alert: bool,
}

/// Read the ServerHello suite, the DH prime size and any alert from a server
/// flight (an alert, a closed connection or a truncated read leave the
/// fields they did not reach unset).
pub(super) fn parse_flight(flight: &[u8]) -> DheFlight {
    // Handshake messages may span records, so join the handshake payloads.
    let mut parsed = DheFlight::default();
    let mut handshake = Vec::new();
    let mut offset = 0;
    while let Some(header) = flight.get(offset..offset + 5) {
        let end = offset + 5 + usize::from(u16::from_be_bytes([header[3], header[4]]));
        let Some(payload) = flight.get(offset + 5..end) else {
            break;
        };
        match header[0] {
            CONTENT_TYPE_HANDSHAKE => handshake.extend_from_slice(payload),
            CONTENT_TYPE_ALERT => parsed.alert = true,
            _ => {}
        }
        offset = end;
    }

    let mut position = 0;
    while let Some(header) = handshake.get(position..position + 4) {
        let end = position
            + 4
            + ((usize::from(header[1]) << 16) | (usize::from(header[2]) << 8))
            + usize::from(header[3]);
        let Some(body) = handshake.get(position + 4..end) else {
            break;
        };
        match header[0] {
            // ServerHello: version, random[32], session_id<0..32>, suite.
            HANDSHAKE_TYPE_SERVER_HELLO => {
                parsed.suite = body
                    .get(34)
                    .and_then(|sid_len| {
                        body.get(35 + usize::from(*sid_len)..37 + usize::from(*sid_len))
                    })
                    .map(|suite| u16::from_be_bytes([suite[0], suite[1]]));
            }
            // ServerDHParams: dh_p<1..2^16-1>, dh_g, dh_Ys, then the signature.
            HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE => {
                let prime = dh_prime(body);
                parsed.dh_bits = prime.and_then(prime_bits);
                parsed.common_prime =
                    prime.is_some_and(crate::protocols::intolerance::is_weak_common_prime);
                break;
            }
            _ => {}
        }
        position = end;
    }
    parsed
}

/// The prime `p` of a ServerDHParams body.
fn dh_prime(body: &[u8]) -> Option<&[u8]> {
    let prime_len = usize::from(u16::from_be_bytes([*body.first()?, *body.get(1)?]));
    body.get(2..2 + prime_len)
}

fn prime_bits(prime: &[u8]) -> Option<u32> {
    let first = prime.iter().position(|byte| *byte != 0)?;
    let significant = u32::try_from(prime.len() - first).ok()?;
    Some(significant * 8 - prime[first].leading_zeros())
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

    fn record(content_type: u8, version: u16, payload: &[u8]) -> Vec<u8> {
        let mut record = vec![content_type];
        record.extend_from_slice(&version.to_be_bytes());
        record.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        record.extend_from_slice(payload);
        record
    }

    /// A DHE server flight (ServerHello selecting `suite`, an empty
    /// Certificate as a real server sends before it, ServerKeyExchange
    /// with `prime`, ServerHelloDone) in records and a ServerHello of
    /// `version`, its handshake payload split across two records.
    pub(in crate::vulnerabilities::logjam) fn dhe_flight_for(
        version: u16,
        suite: u16,
        prime: &[u8],
    ) -> Vec<u8> {
        let mut hello = version.to_be_bytes().to_vec();
        hello.extend_from_slice(&[0x5a; 32]);
        hello.push(0x00);
        hello.extend_from_slice(&suite.to_be_bytes());
        hello.push(0x00);
        let mut params = (prime.len() as u16).to_be_bytes().to_vec();
        params.extend_from_slice(prime);
        params.extend_from_slice(&[0x00, 0x01, 0x02, 0x00, 0x01, 0x05]);
        let mut handshake = handshake_message(0x02, &hello);
        handshake.extend(handshake_message(0x0b, &[0x00, 0x00, 0x00]));
        handshake.extend(handshake_message(0x0c, &params));
        handshake.extend(handshake_message(0x0e, &[]));
        let (first, second) = handshake.split_at(5);
        let mut flight = record(0x16, version, first);
        flight.extend(record(0x16, version, second));
        flight
    }

    pub(in crate::vulnerabilities::logjam) fn dhe_flight(prime: &[u8]) -> Vec<u8> {
        dhe_flight_for(0x0303, 0x0016, prime)
    }

    #[test]
    fn measures_the_dh_prime_and_suite_across_records() {
        let mut prime = vec![0xff; 64];
        assert_eq!(
            parse_flight(&dhe_flight(&prime)),
            DheFlight {
                suite: Some(0x0016),
                dh_bits: Some(512),
                common_prime: false,
                alert: false
            }
        );
        // A leading zero byte and a short top byte are not significant bits.
        prime[0] = 0x00;
        prime[1] = 0x01;
        assert_eq!(parse_flight(&dhe_flight(&prime)).dh_bits, Some(497));
        // SSL 3.0 carries the same ServerDHParams.
        let ssl3 = parse_flight(&dhe_flight_for(0x0300, 0x0033, &[0xff; 128]));
        assert_eq!((ssl3.suite, ssl3.dh_bits), (Some(0x0033), Some(1024)));
    }

    #[test]
    fn flights_without_a_complete_server_key_exchange_have_no_dh_bits() {
        let alert = parse_flight(&record(0x15, 0x0303, &[0x02, 0x28]));
        assert_eq!(
            alert,
            DheFlight {
                alert: true,
                ..DheFlight::default()
            }
        );
        assert_eq!(parse_flight(&[]), DheFlight::default());
        let flight = dhe_flight(&[0xff; 64]);
        // The second record is cut: the ServerHello is incomplete.
        assert_eq!(
            parse_flight(&flight[..flight.len() - 20]),
            DheFlight::default()
        );
        // One record whose ServerKeyExchange is cut short.
        let mut joined = flight[..5].to_vec();
        joined.extend_from_slice(&flight[5..10]);
        joined.extend_from_slice(&flight[15..flight.len() - 20]);
        let payload_len = (joined.len() - 5) as u16;
        joined[3..5].copy_from_slice(&payload_len.to_be_bytes());
        let truncated = parse_flight(&joined);
        assert_eq!((truncated.suite, truncated.dh_bits), (Some(0x0016), None));
        // A ServerHello too short to hold its cipher suite.
        let hello_only = record(0x16, 0x0303, &handshake_message(0x02, &[0x03, 0x03]));
        assert_eq!(parse_flight(&hello_only), DheFlight::default());
        // A ServerKeyExchange too short for its prime length.
        let short = record(0x16, 0x0303, &handshake_message(0x0c, &[0x00]));
        assert_eq!(parse_flight(&short), DheFlight::default());
        // Records of other content types are skipped.
        let mut skipped = record(0x17, 0x0303, &[0x00]);
        skipped.extend(dhe_flight(&[0xff; 64]));
        assert_eq!(parse_flight(&skipped).dh_bits, Some(512));
    }

    /// RFC 2409 Oakley group 2, the 1024-bit common prime.
    pub(in crate::vulnerabilities::logjam) const OAKLEY_GROUP_2: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF";

    #[test]
    fn a_known_common_prime_is_flagged() {
        let oakley2 = hex::decode(OAKLEY_GROUP_2).unwrap();
        let flight = parse_flight(&dhe_flight(&oakley2));
        assert_eq!((flight.dh_bits, flight.common_prime), (Some(1024), true));
    }

    #[test]
    fn client_hello_offers_every_dhe_suite() {
        let hello = client_hello(Some("example.com")).unwrap();
        let offered = crate::vulnerabilities::test_support::offered_cipher_suites(&hello);
        assert_eq!(offered, DHE_SUITES);
        // Legacy and export DHE suites the local OpenSSL cannot offer.
        for suite in [
            0x0016, 0x0013, 0x0015, 0x0012, 0x0014, 0x0011, 0x0063, 0x0065,
        ] {
            assert!(offered.contains(&suite), "{suite:#06x}");
        }
    }
}
