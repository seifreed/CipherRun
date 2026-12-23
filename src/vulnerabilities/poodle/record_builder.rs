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
// (CVE-2019-1559) holds no data, only a wrong MAC plus padding. The
// CVE-2016-2107 record (Filippo Valsorda's tester) is two blocks of valid
// padding and nothing else: no room for a MAC.

use crate::Result;

use super::MalformedRecordType;
use super::record_layer::SessionKeys;

/// A crafted record the probe encrypts and sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CraftedRecord {
    /// CVE-2019-1559: zero bytes of data, a wrong MAC, and padding that is
    /// either valid or wrong in its first byte.
    ZeroLength { valid_padding: bool },
    /// A padcheck vector carrying an application request.
    Oracle(MalformedRecordType),
    /// CVE-2016-2107: two blocks, every byte the padding length, so the
    /// padding is valid and covers the whole record, leaving no MAC.
    PaddingOnly,
}

/// Plaintext (data, MAC, padding) of `record` under `keys`.
pub(super) fn crafted_plaintext(
    record: CraftedRecord,
    keys: &SessionKeys,
    request: &[u8],
) -> Result<Vec<u8>> {
    match record {
        CraftedRecord::ZeroLength { valid_padding } => Ok(zero_length_plaintext(
            keys.suite.mac.len(),
            keys.block_len(),
            valid_padding,
        )),
        CraftedRecord::Oracle(kind) => Ok(oracle_plaintext(
            kind,
            request,
            &keys.record_mac(request)?,
            keys.block_len(),
        )),
        CraftedRecord::PaddingOnly => Ok(padding_only_plaintext(keys.block_len())),
    }
}

/// Two blocks of padding whose length byte covers both of them.
pub(super) fn padding_only_plaintext(block: usize) -> Vec<u8> {
    vec![(2 * block - 1) as u8; 2 * block]
}

/// Zero bytes of data, a wrong MAC and padding that is either valid or
/// wrong in its first byte.
pub(super) fn zero_length_plaintext(mac_len: usize, block: usize, valid_padding: bool) -> Vec<u8> {
    let pad_total = block - mac_len % block;
    let pad_byte = (pad_total - 1) as u8;
    let mut plaintext = vec![0xA5; mac_len];
    plaintext.extend(std::iter::repeat_n(pad_byte, pad_total));
    if !valid_padding {
        plaintext[mac_len] ^= 0xFF;
    }
    plaintext
}

/// `request | mac | one block of padding` for a padcheck vector; `mac` is
/// the valid MAC of `request`, `block` the cipher block size.
pub(super) fn oracle_plaintext(
    kind: MalformedRecordType,
    request: &[u8],
    mac: &[u8],
    block: usize,
) -> Vec<u8> {
    let mut plaintext = [request, mac].concat();
    let block = block as u8;
    match kind {
        MalformedRecordType::ValidPaddingOnly => {
            plaintext.extend((0..block - 1).chain([0]));
        }
        MalformedRecordType::ValidMacOnly | MalformedRecordType::BothInvalid => {
            plaintext.extend((2..=block).rev().chain([block - 1]));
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
pub(super) fn application_request(
    host: &str,
    starttls: bool,
    mac_len: usize,
    block: usize,
) -> Vec<u8> {
    let request = |filler: &str| match starttls {
        true => format!("NOOP{filler}\r\n"),
        false => format!("GET /{filler} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    };
    let overrun = (request("").len() + mac_len) % block;
    let filler = match (overrun, starttls) {
        (0, _) => String::new(),
        (_, true) => " ".repeat(block - overrun),
        (_, false) => "a".repeat(block - overrun),
    };
    request(&filler).into_bytes()
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_length_plaintext_is_mac_plus_block_aligned_padding() {
        for block in [8, 16] {
            for mac_len in [20, 32, 48] {
                let valid = zero_length_plaintext(mac_len, block, true);
                assert_eq!(valid.len() % block, 0);
                let pad_byte = *valid.last().unwrap();
                let padding = &valid[mac_len..];
                assert_eq!(padding.len(), usize::from(pad_byte) + 1);
                assert!(padding.iter().all(|&byte| byte == pad_byte));

                let invalid = zero_length_plaintext(mac_len, block, false);
                assert_eq!(invalid.len(), valid.len());
                assert_eq!(invalid.last(), valid.last());
                assert_ne!(invalid[mac_len], pad_byte);
            }
        }
    }

    #[test]
    fn padding_only_plaintext_is_two_blocks_of_valid_padding() {
        let plaintext = padding_only_plaintext(16);
        assert_eq!(plaintext.len(), 32);
        assert!(plaintext.iter().all(|&byte| byte == 31));
    }

    #[test]
    fn requests_are_block_aligned_with_the_mac() {
        for block in [8, 16] {
            for mac_len in [20, 32, 48] {
                for starttls in [false, true] {
                    let request = application_request("example.test", starttls, mac_len, block);
                    assert_eq!((request.len() + mac_len) % block, 0, "{mac_len} {starttls}");
                    let text = String::from_utf8(request).unwrap();
                    assert!(text.ends_with("\r\n"), "{text}");
                    match starttls {
                        true => assert!(text.starts_with("NOOP")),
                        false => assert!(text.contains("Host: example.test\r\n")),
                    }
                }
            }
        }
        // Already aligned: no filler.
        let bare = "GET / HTTP/1.1\r\nHost: h\r\n\r\n".len();
        let mac_len = 16 - bare % 16 + 16;
        assert_eq!(application_request("h", false, mac_len, 16).len(), bare);
    }

    /// The padcheck vectors, checked the way a receiver strips them.
    #[test]
    fn oracle_vectors_match_padcheck_modes() {
        for block in [8usize, 16] {
            let request = application_request("h", false, 20, block);
            let mac = [0x5Au8; 20];
            let aligned = request.len() + mac.len();

            let valid_padding =
                oracle_plaintext(MalformedRecordType::ValidPaddingOnly, &request, &mac, block);
            assert_eq!(valid_padding.len(), aligned + block);
            // Padding length 0: only the last byte is padding, so the MAC the
            // receiver checks is the block-1 bytes of mode-1 filler plus MAC
            // bytes.
            assert_eq!(valid_padding.last(), Some(&0));
            assert_eq!(
                &valid_padding[aligned..aligned + block - 1],
                &(0..block as u8 - 1).collect::<Vec<u8>>()[..]
            );
            assert_eq!(
                &valid_padding[..aligned],
                &[&request[..], &mac[..]].concat()[..]
            );

            let valid_mac =
                oracle_plaintext(MalformedRecordType::ValidMacOnly, &request, &mac, block);
            let padding = &valid_mac[aligned..];
            // The length byte covers the whole block; the others are wrong.
            assert_eq!(padding.len(), block);
            assert_eq!(usize::from(padding[block - 1]), block - 1);
            assert!(
                padding[..block - 1]
                    .iter()
                    .any(|&byte| usize::from(byte) != block - 1)
            );
            assert_eq!(usize::from(padding[0]), block);
            assert_eq!(&valid_mac[request.len()..aligned], &mac);

            let both = oracle_plaintext(MalformedRecordType::BothInvalid, &request, &mac, block);
            assert_eq!(both[aligned..], valid_mac[aligned..]);
            assert_ne!(both[request.len()..aligned], mac);
            assert_eq!(both[request.len() + 1..aligned], mac[1..]);
        }
    }
}
