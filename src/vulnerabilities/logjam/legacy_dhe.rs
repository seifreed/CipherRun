//! DH group measurement for legacy DHE suites over a raw handshake.
//!
//! The weak-DH probe negotiates DHE through the vendored OpenSSL, which cannot
//! offer 3DES, DES, SEED or RC4 suites. A server whose only DHE suites are such
//! legacy suites (for example `EDH-RSA-DES-CBC3-SHA` with a 512-bit group)
//! therefore refused that probe and was reported as not supporting DHE. Offering
//! those suites by wire ID and reading the DH prime from the ServerKeyExchange
//! measures the group without completing the handshake.

use crate::Result;
use crate::constants::{CONTENT_TYPE_HANDSHAKE, HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE};
use crate::protocols::Protocol;
use crate::protocols::handshake::ClientHelloBuilder;

/// DHE suites the vendored OpenSSL cannot offer: 3DES, DES, SEED and RC4 with
/// RSA or DSS authentication.
pub(super) const LEGACY_DHE_SUITES: &[u16] =
    &[0x0016, 0x0013, 0x0015, 0x0012, 0x009a, 0x0099, 0x0066];

/// TLS 1.2 ClientHello offering only [`LEGACY_DHE_SUITES`].
pub(super) fn client_hello(sni_hostname: Option<&str>) -> Result<Vec<u8>> {
    let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
    builder.add_ciphers(LEGACY_DHE_SUITES);
    builder.build_with_defaults(sni_hostname)
}

/// Bit length of the DH prime `p` carried by the ServerKeyExchange of a server
/// flight, or `None` when the flight holds no complete ServerKeyExchange (an
/// alert, a closed connection or a truncated read).
pub(super) fn server_key_exchange_dh_bits(flight: &[u8]) -> Option<u32> {
    // Handshake messages may span records, so join the handshake payloads.
    let mut handshake = Vec::new();
    let mut offset = 0;
    while let Some(header) = flight.get(offset..offset + 5) {
        let end = offset + 5 + usize::from(u16::from_be_bytes([header[3], header[4]]));
        let Some(payload) = flight.get(offset + 5..end) else {
            break;
        };
        if header[0] == CONTENT_TYPE_HANDSHAKE {
            handshake.extend_from_slice(payload);
        }
        offset = end;
    }

    let mut position = 0;
    while let Some(header) = handshake.get(position..position + 4) {
        let end = position
            + 4
            + ((usize::from(header[1]) << 16) | (usize::from(header[2]) << 8))
            + usize::from(header[3]);
        if header[0] == HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE {
            // ServerDHParams: dh_p<1..2^16-1>, dh_g, dh_Ys, then the signature.
            let body = handshake.get(position + 4..end)?;
            let prime_len = usize::from(u16::from_be_bytes([*body.first()?, *body.get(1)?]));
            let prime = body.get(2..2 + prime_len)?;
            let first = prime.iter().position(|byte| *byte != 0)?;
            let significant = u32::try_from(prime.len() - first).ok()?;
            return Some(significant * 8 - prime[first].leading_zeros());
        }
        position = end;
    }
    None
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

    pub(in crate::vulnerabilities::logjam) fn dhe_flight(prime: &[u8]) -> Vec<u8> {
        let mut params = (prime.len() as u16).to_be_bytes().to_vec();
        params.extend_from_slice(prime);
        params.extend_from_slice(&[0x00, 0x01, 0x02, 0x00, 0x01, 0x05]);
        let mut handshake = handshake_message(0x02, &[0x03, 0x03]);
        handshake.extend(handshake_message(0x0c, &params));
        handshake.extend(handshake_message(0x0e, &[]));
        // Split the handshake payload across two records.
        let (first, second) = handshake.split_at(5);
        let mut flight = record(0x16, first);
        flight.extend(record(0x16, second));
        flight
    }

    #[test]
    fn measures_the_dh_prime_across_records() {
        let mut prime = vec![0xff; 64];
        assert_eq!(server_key_exchange_dh_bits(&dhe_flight(&prime)), Some(512));
        // A leading zero byte and a short top byte are not significant bits.
        prime[0] = 0x00;
        prime[1] = 0x01;
        assert_eq!(server_key_exchange_dh_bits(&dhe_flight(&prime)), Some(497));
    }

    #[test]
    fn flights_without_a_complete_server_key_exchange_have_no_dh_bits() {
        let alert = record(0x15, &[0x02, 0x28]);
        assert_eq!(server_key_exchange_dh_bits(&alert), None);
        assert_eq!(server_key_exchange_dh_bits(&[]), None);
        let flight = dhe_flight(&[0xff; 64]);
        assert_eq!(
            server_key_exchange_dh_bits(&flight[..flight.len() - 20]),
            None
        );
        let hello_only = record(0x16, &handshake_message(0x02, &[0x03, 0x03]));
        assert_eq!(server_key_exchange_dh_bits(&hello_only), None);
    }

    #[test]
    fn client_hello_offers_only_the_legacy_dhe_suites() {
        let hello = client_hello(Some("example.com")).unwrap();
        assert_eq!(
            crate::vulnerabilities::test_support::offered_cipher_suites(&hello),
            LEGACY_DHE_SUITES
        );
    }
}
