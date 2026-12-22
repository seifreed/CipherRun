// Plaintexts of the crafted CBC records the POODLE padding-oracle checks send
//
// The oracle vectors are those of Tripwire's padcheck (Craig Young, "Zombie
// POODLE and GOLDENDOODLE", Black Hat Asia 2019; padding modes 1 and 3) and
// RUB-NDS TLS-Padding-Oracles (Merget et al., USENIX Security 2019). Each
// record carries an application request sized so that request + MAC is
// block-aligned and the padding fills a whole 16-byte block:
//
//   ValidPaddingOnly  request | MAC | 00 01 .. 0e 00   (padcheck mode 1)
//     padding length 0 is valid, so the receiver takes the MAC from the
//     15 bytes before it: valid padding, invalid MAC.
//   ValidMacOnly      request | MAC | 10 0f .. 02 0f   (padcheck mode 3)
//     the length byte is right but the other padding bytes are not, as in
//     POODLE: invalid padding, valid MAC.
//   BothInvalid       the ValidMacOnly record with one MAC byte flipped:
//     the same invalid padding, invalid MAC.
//
// Zombie POODLE compares ValidMacOnly with BothInvalid (only MAC validity
// differs); GOLDENDOODLE compares ValidPaddingOnly with BothInvalid (padding
// validity differs, the MAC is invalid in both). The OpenSSL 0-Length record
// (CVE-2019-1559) holds no data, only a wrong MAC plus padding.

use crate::Result;

use super::MalformedRecordType;
use super::encrypted_probe::SessionKeys;

/// AES block size.
const BLOCK: usize = 16;

/// A crafted record the probe encrypts and sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CraftedRecord {
    /// CVE-2019-1559: zero bytes of data, a wrong MAC, and padding that is
    /// either valid or wrong in its first byte.
    ZeroLength { valid_padding: bool },
    /// A padcheck vector carrying an application request.
    Oracle(MalformedRecordType),
}

/// Plaintext (data, MAC, padding) of `record` under `keys`.
pub(super) fn crafted_plaintext(
    record: CraftedRecord,
    keys: &SessionKeys,
    request: &[u8],
) -> Result<Vec<u8>> {
    match record {
        CraftedRecord::ZeroLength { valid_padding } => {
            Ok(zero_length_plaintext(keys.suite.mac_len, valid_padding))
        }
        CraftedRecord::Oracle(kind) => {
            Ok(oracle_plaintext(kind, request, &keys.record_mac(request)?))
        }
    }
}

/// Zero bytes of data, a wrong MAC and padding that is either valid or
/// wrong in its first byte.
pub(super) fn zero_length_plaintext(mac_len: usize, valid_padding: bool) -> Vec<u8> {
    let pad_total = BLOCK - mac_len % BLOCK;
    let pad_byte = (pad_total - 1) as u8;
    let mut plaintext = vec![0xA5; mac_len];
    plaintext.extend(std::iter::repeat_n(pad_byte, pad_total));
    if !valid_padding {
        plaintext[mac_len] ^= 0xFF;
    }
    plaintext
}

/// `request | mac | one block of padding` for a padcheck vector; `mac` is
/// the valid MAC of `request`.
pub(super) fn oracle_plaintext(kind: MalformedRecordType, request: &[u8], mac: &[u8]) -> Vec<u8> {
    let mut plaintext = [request, mac].concat();
    match kind {
        MalformedRecordType::ValidPaddingOnly => {
            plaintext.extend((0..BLOCK as u8 - 1).chain([0]));
        }
        MalformedRecordType::ValidMacOnly | MalformedRecordType::BothInvalid => {
            plaintext.extend((2..=BLOCK as u8).rev().chain([BLOCK as u8 - 1]));
        }
    }
    if matches!(kind, MalformedRecordType::BothInvalid) {
        plaintext[request.len()] ^= 0x01;
    }
    plaintext
}

/// The application request the oracle records carry, padded so that
/// request + MAC is block-aligned: an HTTP GET (as padcheck sends) or, over
/// STARTTLS, a NOOP command. A server that accepts the record answers it.
pub(super) fn application_request(host: &str, starttls: bool, mac_len: usize) -> Vec<u8> {
    let request = |filler: &str| match starttls {
        true => format!("NOOP{filler}\r\n"),
        false => format!("GET /{filler} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    };
    let overrun = (request("").len() + mac_len) % BLOCK;
    let filler = match (overrun, starttls) {
        (0, _) => String::new(),
        (_, true) => " ".repeat(BLOCK - overrun),
        (_, false) => "a".repeat(BLOCK - overrun),
    };
    request(&filler).into_bytes()
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_length_plaintext_is_mac_plus_block_aligned_padding() {
        for mac_len in [20, 32, 48] {
            let valid = zero_length_plaintext(mac_len, true);
            assert_eq!(valid.len() % BLOCK, 0);
            let pad_byte = *valid.last().unwrap();
            let padding = &valid[mac_len..];
            assert_eq!(padding.len(), usize::from(pad_byte) + 1);
            assert!(padding.iter().all(|&byte| byte == pad_byte));

            let invalid = zero_length_plaintext(mac_len, false);
            assert_eq!(invalid.len(), valid.len());
            assert_eq!(invalid.last(), valid.last());
            assert_ne!(invalid[mac_len], pad_byte);
        }
    }

    #[test]
    fn requests_are_block_aligned_with_the_mac() {
        for mac_len in [20, 32, 48] {
            for starttls in [false, true] {
                let request = application_request("example.test", starttls, mac_len);
                assert_eq!((request.len() + mac_len) % BLOCK, 0, "{mac_len} {starttls}");
                let text = String::from_utf8(request).unwrap();
                assert!(text.ends_with("\r\n"), "{text}");
                match starttls {
                    true => assert!(text.starts_with("NOOP")),
                    false => assert!(text.contains("Host: example.test\r\n")),
                }
            }
        }
        // Already aligned: no filler.
        let bare = "GET / HTTP/1.1\r\nHost: h\r\n\r\n".len();
        let mac_len = BLOCK - bare % BLOCK + BLOCK;
        assert_eq!(application_request("h", false, mac_len).len(), bare);
    }

    /// The padcheck vectors, checked the way a receiver strips them.
    #[test]
    fn oracle_vectors_match_padcheck_modes() {
        let request = application_request("h", false, 20);
        let mac = [0x5Au8; 20];
        let aligned = request.len() + mac.len();

        let valid_padding = oracle_plaintext(MalformedRecordType::ValidPaddingOnly, &request, &mac);
        assert_eq!(valid_padding.len(), aligned + BLOCK);
        // Padding length 0: only the last byte is padding, so the MAC the
        // receiver checks is the 15 bytes of mode-1 filler plus 5 MAC bytes.
        assert_eq!(valid_padding.last(), Some(&0));
        assert_eq!(
            &valid_padding[aligned..aligned + 15],
            &(0..15).collect::<Vec<u8>>()[..]
        );
        assert_eq!(
            &valid_padding[..aligned],
            &[&request[..], &mac[..]].concat()[..]
        );

        let valid_mac = oracle_plaintext(MalformedRecordType::ValidMacOnly, &request, &mac);
        let padding = &valid_mac[aligned..];
        // The length byte (15) covers the whole block; the others are wrong.
        assert_eq!(padding.len(), BLOCK);
        assert_eq!(padding[BLOCK - 1], 15);
        assert!(padding[..BLOCK - 1].iter().any(|&byte| byte != 15));
        assert_eq!(padding[0], 16);
        assert_eq!(&valid_mac[request.len()..aligned], &mac);

        let both = oracle_plaintext(MalformedRecordType::BothInvalid, &request, &mac);
        assert_eq!(both[aligned..], valid_mac[aligned..]);
        assert_ne!(both[request.len()..aligned], mac);
        assert_eq!(both[request.len() + 1..aligned], mac[1..]);
    }
}
