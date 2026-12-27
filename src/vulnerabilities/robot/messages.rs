use crate::Result;
use crate::constants::{
    CONTENT_TYPE_HANDSHAKE, HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE, HANDSHAKE_TYPE_FINISHED,
};
use crate::utils::invalid_input_length::{u16_len, u24_len};

/// Length of the TLS premaster secret carried inside the PKCS#1 block.
const PREMASTER_LEN: usize = 48;

/// PKCS#1 v1.5 plaintext blocks from the ROBOT paper (Böck, Somorovsky,
/// Young). Vector 0 is correctly formatted; the others break the padding in
/// the ways a Bleichenbacher oracle distinguishes. Every block starts below
/// 0x80, so it is smaller than the modulus and is a valid RSA input: sending
/// raw byte patterns instead (for example all 0xff, which exceeds the
/// modulus) made patched servers answer differently per pattern and produced
/// false oracles.
pub(super) fn robot_plaintext(variant: u8, key_len: usize) -> Result<Vec<u8>> {
    // 2-byte header + at least 8 padding bytes + separator + premaster secret.
    if key_len < 2 + 8 + 1 + PREMASTER_LEN {
        return Err(crate::TlsError::InvalidInput {
            message: "ROBOT RSA modulus too small for a PKCS#1 premaster block".to_string(),
        });
    }
    let pad_len = key_len - 3 - PREMASTER_LEN;
    // Non-zero padding and premaster bytes, so only the intended separator is 0.
    let padding: Vec<u8> = (0..pad_len).map(|i| (i % 255) as u8 + 1).collect();
    let mut premaster = vec![0x03, 0x03];
    premaster.extend((0..PREMASTER_LEN - 2).map(|i| (i % 254) as u8 + 2));

    let mut block = Vec::with_capacity(key_len);
    match variant {
        // Correct PKCS#1 framing and TLS 1.2 premaster version.
        0 => {
            block.extend_from_slice(&[0x00, 0x02]);
            block.extend_from_slice(&padding);
            block.push(0x00);
            block.extend_from_slice(&premaster);
        }
        // Wrong block-type header.
        1 => {
            block.extend_from_slice(&[0x41, 0x17]);
            block.extend_from_slice(&padding);
            block.push(0x00);
            block.extend_from_slice(&premaster);
        }
        // Separator at the wrong position (premaster too long).
        2 => {
            block.extend_from_slice(&[0x00, 0x02]);
            block.extend_from_slice(&padding[..8]);
            block.push(0x00);
            block.extend_from_slice(&padding[8..]);
            block.extend_from_slice(&premaster);
        }
        // No separator at all.
        3 => {
            block.extend_from_slice(&[0x00, 0x02]);
            block.extend_from_slice(&padding);
            block.push(0x11);
            block.extend_from_slice(&premaster);
        }
        // Correct framing but wrong premaster version.
        _ => {
            block.extend_from_slice(&[0x00, 0x02]);
            block.extend_from_slice(&padding);
            block.push(0x00);
            block.extend_from_slice(&[0x02, 0x02]);
            block.extend_from_slice(&premaster[2..]);
        }
    }
    Ok(block)
}

/// Encrypt a ROBOT plaintext block with the server's RSA public key.
///
/// The block is encrypted as textbook RSA, `(m mod n)^e mod n`, the way
/// robot-detect does it. The paper vectors keep the first byte below 0x80,
/// which is below the top byte of every whole-byte modulus, but a modulus
/// whose bit length is not a multiple of eight (e.g. 1025 bits, top byte
/// 0x01) is smaller than the wrong-header vector. OpenSSL's raw NoPadding
/// encryption refuses such a block, which used to drop that sample and could
/// turn the verdict inconclusive; reducing it modulo n still yields a valid
/// ciphertext whose decryption is not PKCS#1 conformant.
pub(super) fn robot_ciphertext(
    variant: u8,
    rsa: &openssl::rsa::RsaRef<openssl::pkey::Public>,
) -> Result<Vec<u8>> {
    use openssl::bn::{BigNum, BigNumContext};

    // `RsaRef::size` is a u32 byte count; it always fits the >=32-bit usize
    // of every supported target.
    let key_len = rsa.size() as usize;
    let block = robot_plaintext(variant, key_len)?;
    let mut ctx = BigNumContext::new()?;
    let plaintext = BigNum::from_slice(&block)?;
    let mut reduced = BigNum::new()?;
    reduced.nnmod(&plaintext, rsa.n(), &mut ctx)?;
    let mut ciphertext = BigNum::new()?;
    ciphertext.mod_exp(&reduced, rsa.e(), rsa.n(), &mut ctx)?;
    // The ciphertext is below n, so it always fits the modulus byte length.
    Ok(ciphertext.to_vec_padded(rsa.n().num_bytes())?)
}

pub(super) fn client_key_exchange(ciphertext: &[u8], record_version: u16) -> Result<Vec<u8>> {
    // The 2-byte RSA length prefix bounds the ciphertext to u16 first, so the
    // +2 (handshake body) and +6 (record body) sums below cannot overflow
    // usize; the record-length conversion still rejects sums above u16::MAX.
    let key_len = u16_len(ciphertext.len(), "ROBOT RSA ciphertext")?;
    // SSL 3.0 sends the encrypted premaster secret without the length prefix
    // TLS added (RFC 6101 §5.6.7.1, RFC 5246 §7.4.7.1): a prefixed one made
    // an SSL 3.0-only server read two bytes too many ("data greater than mod
    // len") and answer every vector the same way, leaving ROBOT inconclusive.
    let length_prefix = if record_version == crate::constants::VERSION_SSL_3_0 {
        Vec::new()
    } else {
        key_len.to_be_bytes().to_vec()
    };
    let handshake_len = ciphertext.len() + length_prefix.len();
    let record_body_len = u16_len(handshake_len + 4, "ROBOT ClientKeyExchange record length")?;
    let handshake_body_len = u24_len(handshake_len, "ROBOT ClientKeyExchange handshake")?;

    let mut msg = Vec::new();
    msg.push(CONTENT_TYPE_HANDSHAKE);
    msg.extend_from_slice(&record_version.to_be_bytes());
    msg.extend_from_slice(&record_body_len.to_be_bytes());
    msg.push(HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE);
    msg.extend_from_slice(&handshake_body_len);
    msg.extend_from_slice(&length_prefix);
    msg.extend_from_slice(ciphertext);
    Ok(msg)
}

pub(super) fn finished(record_version: u16) -> Vec<u8> {
    let [major, minor] = record_version.to_be_bytes();
    vec![
        CONTENT_TYPE_HANDSHAKE,
        major,
        minor,
        0x00,
        0x10,
        HANDSHAKE_TYPE_FINISHED,
        0x00,
        0x00,
        0x0c,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
    ]
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{VERSION_TLS_1_0, VERSION_TLS_1_2};
    use openssl::rsa::{Padding, Rsa};

    #[test]
    fn robot_plaintexts_follow_the_paper_vectors() {
        let key_len = 128;
        let blocks: Vec<Vec<u8>> = (0..5)
            .map(|variant| robot_plaintext(variant, key_len).unwrap())
            .collect();
        for block in &blocks {
            assert_eq!(block.len(), key_len);
            // Below 0x80: always smaller than an RSA modulus of this length.
            assert!(block[0] < 0x80);
        }
        let separator = key_len - PREMASTER_LEN - 1;
        assert_eq!(&blocks[0][..2], &[0x00, 0x02]);
        assert_eq!(blocks[0][separator], 0x00);
        assert_eq!(&blocks[0][separator + 1..separator + 3], &[0x03, 0x03]);
        assert_eq!(&blocks[1][..2], &[0x41, 0x17]);
        assert_eq!(blocks[2][10], 0x00);
        assert_eq!(
            blocks[2].iter().skip(2).filter(|byte| **byte == 0).count(),
            1
        );
        assert!(blocks[3].iter().skip(2).all(|byte| *byte != 0));
        assert_eq!(&blocks[4][separator + 1..separator + 3], &[0x02, 0x02]);
        assert!(robot_plaintext(0, 58).is_err());
    }

    #[test]
    fn robot_ciphertexts_decrypt_to_their_plaintext_blocks() {
        let private = Rsa::generate(1024).unwrap();
        let public = Rsa::from_public_components(
            private.n().to_owned().unwrap(),
            private.e().to_owned().unwrap(),
        )
        .unwrap();
        for variant in 0..5 {
            let ciphertext = robot_ciphertext(variant, &public).unwrap();
            let mut plaintext = vec![0; 128];
            let len = private
                .private_decrypt(&ciphertext, &mut plaintext, Padding::NONE)
                .unwrap();
            assert_eq!(plaintext[..len], robot_plaintext(variant, 128).unwrap());
        }
        let tiny = Rsa::generate(512).unwrap();
        let tiny_public =
            Rsa::from_public_components(tiny.n().to_owned().unwrap(), tiny.e().to_owned().unwrap())
                .unwrap();
        assert!(robot_ciphertext(0, &tiny_public).is_ok());
    }

    #[test]
    fn robot_ciphertext_reports_vectors_above_an_odd_bit_modulus() {
        // A 1025-bit modulus is 129 bytes with top byte 0x01: the correctly
        // framed vector (0x00 0x02 ...) fits, and the wrong-header vector
        // (0x41 0x17 ...) exceeds the modulus. Raw RSA used to refuse it; it
        // is now reduced modulo n, so every variant yields a valid ciphertext.
        let private = Rsa::generate(1025).unwrap();
        let public = Rsa::from_public_components(
            private.n().to_owned().unwrap(),
            private.e().to_owned().unwrap(),
        )
        .unwrap();
        assert_eq!(public.size(), 129);
        for variant in 0..5 {
            assert_eq!(robot_ciphertext(variant, &public).unwrap().len(), 129);
        }
        assert!(
            public
                .public_encrypt(
                    &robot_plaintext(1, 129).unwrap(),
                    &mut [0; 129],
                    Padding::NONE
                )
                .is_err()
        );
    }

    #[test]
    fn robot_wrong_header_vector_is_reduced_modulo_an_odd_bit_modulus() {
        use openssl::bn::{BigNum, BigNumContext};

        let private = Rsa::generate(1025).unwrap();
        let public = Rsa::from_public_components(
            private.n().to_owned().unwrap(),
            private.e().to_owned().unwrap(),
        )
        .unwrap();
        let ciphertext = robot_ciphertext(1, &public).unwrap();
        let mut decrypted = vec![0; 129];
        let len = private
            .private_decrypt(&ciphertext, &mut decrypted, Padding::NONE)
            .unwrap();
        let block = robot_plaintext(1, 129).unwrap();
        let mut ctx = BigNumContext::new().unwrap();
        let mut expected = BigNum::new().unwrap();
        expected
            .nnmod(&BigNum::from_slice(&block).unwrap(), private.n(), &mut ctx)
            .unwrap();
        assert_eq!(decrypted[..len], expected.to_vec_padded(129).unwrap());
    }

    #[test]
    fn client_key_exchange_wraps_the_ciphertext() {
        let message = client_key_exchange(&[1, 2, 3, 4], VERSION_TLS_1_2).unwrap();
        assert_eq!(&message[1..3], &[3, 3]);
        assert_eq!(&message[3..5], &[0, 10]);
        assert_eq!(&message[6..9], &[0, 0, 6]);
        assert_eq!(&message[9..11], &[0, 4]);
        assert_eq!(&message[11..], &[1, 2, 3, 4]);
        assert!(client_key_exchange(&vec![0; 65_530], VERSION_TLS_1_2).is_err());
        assert!(client_key_exchange(&vec![0; 65_536], VERSION_TLS_1_2).is_err());
    }

    /// Regression: SSL 3.0 carries the encrypted premaster secret without
    /// TLS's length prefix.
    #[test]
    fn ssl3_client_key_exchange_has_no_length_prefix() {
        let message =
            client_key_exchange(&[1, 2, 3, 4], crate::constants::VERSION_SSL_3_0).unwrap();
        assert_eq!(&message[1..3], &[3, 0]);
        assert_eq!(&message[3..5], &[0, 8]);
        assert_eq!(&message[6..9], &[0, 0, 4]);
        assert_eq!(&message[9..], &[1, 2, 3, 4]);
    }

    #[test]
    fn finished_message_has_the_expected_record_and_handshake_lengths() {
        let message = finished(VERSION_TLS_1_0);
        assert_eq!(&message[1..3], &[3, 1]);
        assert_eq!(&message[3..5], &[0, 16]);
        assert_eq!(&message[6..9], &[0, 0, 12]);
        assert_eq!(message.len(), 21);
    }
}
