#[cfg(test)]
use super::bytes;
use crate::constants::{
    CONTENT_TYPE_HANDSHAKE, EXTENSION_RENEGOTIATION_INFO, HANDSHAKE_TYPE_CLIENT_HELLO,
    VERSION_TLS_1_2,
};
use crate::protocols::handshake::{BROAD_PROBE_CIPHERS, RAW_PROBE_COMPATIBILITY_EXTENSIONS};

/// Longest SNI host_name accepted: DNS names are at most 253 bytes, and the
/// bound keeps the fixed template's length fields in range.
const MAX_SNI_LEN: usize = 255;

pub(super) fn with_renegotiation_info(sni: Option<&str>) -> crate::Result<Vec<u8>> {
    build(true, sni)
}

pub(super) fn without_renegotiation_info(sni: Option<&str>) -> crate::Result<Vec<u8>> {
    build(false, sni)
}

fn build(include_renegotiation_info: bool, sni: Option<&str>) -> crate::Result<Vec<u8>> {
    if sni.is_some_and(|host| host.len() > MAX_SNI_LEN) {
        return Err(crate::TlsError::InvalidInput {
            message: format!("SNI hostname exceeds {MAX_SNI_LEN} bytes"),
        });
    }
    let mut hello = Vec::new();

    hello.push(CONTENT_TYPE_HANDSHAKE);
    hello.extend_from_slice(&VERSION_TLS_1_2.to_be_bytes());

    let len_pos = hello.len();
    hello.extend_from_slice(&[0x00, 0x00]);

    hello.push(HANDSHAKE_TYPE_CLIENT_HELLO);

    let hs_len_pos = hello.len();
    hello.extend_from_slice(&[0x00, 0x00, 0x00]);

    hello.extend_from_slice(&VERSION_TLS_1_2.to_be_bytes());

    let mut random_byte = 0_u8;
    for _ in 0..32 {
        hello.push(random_byte);
        random_byte = random_byte.wrapping_add(13);
    }

    hello.push(0x00); // empty session ID
    // RFC 5746 signalling does not depend on the negotiated suite. Offering
    // only ECDHE-RSA/RSA AES128-GCM without supported_groups or
    // signature_algorithms made ECDSA-only and ECDHE-only servers answer with
    // an alert, so the probe never saw a ServerHello. Offer AEAD and CBC suites
    // with both authentication types plus the extensions those servers need.
    hello.extend_from_slice(&(BROAD_PROBE_CIPHERS.len() as u16 * 2).to_be_bytes());
    for suite in BROAD_PROBE_CIPHERS {
        hello.extend_from_slice(&suite.to_be_bytes());
    }
    hello.extend_from_slice(&[0x01, 0x00]); // null compression

    let ext_pos = hello.len();
    hello.extend_from_slice(&[0x00, 0x00]);
    if let Some(host) = sni {
        // server_name: type 0, server_name_list(host_name(0), host).
        let host_len = host.len() as u16;
        hello.extend_from_slice(&[0x00, 0x00]);
        hello.extend_from_slice(&(host_len + 5).to_be_bytes());
        hello.extend_from_slice(&(host_len + 3).to_be_bytes());
        hello.push(0x00);
        hello.extend_from_slice(&host_len.to_be_bytes());
        hello.extend_from_slice(host.as_bytes());
    }
    hello.extend_from_slice(RAW_PROBE_COMPATIBILITY_EXTENSIONS);
    if include_renegotiation_info {
        hello.extend_from_slice(&EXTENSION_RENEGOTIATION_INFO.to_be_bytes());
        hello.extend_from_slice(&[0x00, 0x01, 0x00]);
    }
    let ext_len = hello.len() - ext_pos - 2;
    // The extension block is a fixed template well below the u16 limit.
    hello[ext_pos..ext_pos + 2].copy_from_slice(&(ext_len as u16).to_be_bytes());

    let hs_len = hello.len() - hs_len_pos - 3;
    // The template is fixed-size and well below TLS's 24-bit handshake limit.
    hello[hs_len_pos..hs_len_pos + 3].copy_from_slice(&[
        (hs_len >> 16) as u8,
        (hs_len >> 8) as u8,
        hs_len as u8,
    ]);

    let rec_len = hello.len() - len_pos - 2;
    hello[len_pos..len_pos + 2].copy_from_slice(&(rec_len as u16).to_be_bytes());

    Ok(hello)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_length_matches_payload() {
        let hello = with_renegotiation_info(None).unwrap();
        let rec_len = bytes::read_u16_at(&hello, 3, "ClientHello record length").unwrap() as usize;
        let hs_len = bytes::read_u24_at(&hello, 6, "ClientHello handshake length").unwrap();

        assert_eq!(rec_len, hello.len() - 5);
        assert_eq!(hs_len, hello.len() - 9);
        let extensions_offset = 44 + 2 + BROAD_PROBE_CIPHERS.len() * 2 + 2;
        assert_eq!(
            usize::from(
                bytes::read_u16_at(&hello, extensions_offset, "ClientHello extensions length")
                    .unwrap()
            ),
            RAW_PROBE_COMPATIBILITY_EXTENSIONS.len() + 5
        );
        assert_eq!(
            hello.len(),
            extensions_offset + 2 + RAW_PROBE_COMPATIBILITY_EXTENSIONS.len() + 5
        );
    }

    #[test]
    fn probes_reach_ecdsa_and_ecdhe_only_servers() {
        for hello in [
            with_renegotiation_info(None).unwrap(),
            without_renegotiation_info(None).unwrap(),
        ] {
            let ciphers = crate::vulnerabilities::test_support::offered_cipher_suites(&hello);
            assert!(ciphers.contains(&0xc02b), "ECDHE-ECDSA suite missing");
            let extensions = crate::vulnerabilities::test_support::offered_extension_types(&hello);
            for extension in [0x000a, 0x000b, 0x000d] {
                assert!(extensions.contains(&extension), "missing {extension:#06x}");
            }
        }
    }

    #[test]
    fn renegotiation_info_extension_is_optional() {
        let with_ext = with_renegotiation_info(None).unwrap();
        let without_ext = without_renegotiation_info(None).unwrap();

        assert!(with_ext.windows(2).any(|w| w == [0xff, 0x01]));
        assert!(!without_ext.windows(2).any(|w| w == [0xff, 0x01]));
    }

    #[test]
    fn probes_carry_the_requested_sni_and_reject_oversized_names() {
        use crate::vulnerabilities::test_support::client_hello_sni;

        for hello in [
            with_renegotiation_info(Some("vhost.example.test")).unwrap(),
            without_renegotiation_info(Some("vhost.example.test")).unwrap(),
        ] {
            assert_eq!(
                client_hello_sni(&hello).as_deref(),
                Some("vhost.example.test")
            );
            let rec_len = bytes::read_u16_at(&hello, 3, "record length").unwrap() as usize;
            assert_eq!(rec_len, hello.len() - 5);
        }
        assert_eq!(
            client_hello_sni(&with_renegotiation_info(None).unwrap()),
            None
        );

        let oversized = "a".repeat(MAX_SNI_LEN + 1);
        assert!(with_renegotiation_info(Some(&oversized)).is_err());
    }
}
