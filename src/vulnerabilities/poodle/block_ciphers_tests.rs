use super::*;

const KEY16: &str = "000102030405060708090a0b0c0d0e0f";
const KEY32: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const IV: &str = "f0e0d0c0b0a090807060504030201000";
const PLAINTEXT: &str = "00112233445566778899aabbccddeeff0123456789abcdeffedcba9876543210";

fn bytes(hex: &str) -> Vec<u8> {
    hex::decode(hex).unwrap()
}

/// Single-block known answers: RFC 3713 Appendix A (Camellia), RFC 5794
/// Appendix A.1 (ARIA), RFC 4269 Appendix B (SEED); the IV is zero, so the
/// CBC block is the ECB block.
#[test]
fn rfc_known_answers() {
    let camellia_key = "0123456789abcdeffedcba9876543210";
    for (cipher, key, plaintext, ciphertext) in [
        (
            BlockCipher::Camellia128,
            camellia_key.to_string(),
            camellia_key,
            "67673138549669730857065648eabe43",
        ),
        (
            BlockCipher::Camellia256,
            format!("{camellia_key}00112233445566778899aabbccddeeff"),
            camellia_key,
            "9acc237dff16d76c20ef7c919e3a7509",
        ),
        (
            BlockCipher::Aria128,
            KEY16.to_string(),
            "00112233445566778899aabbccddeeff",
            "d718fbd6ab644c739da95f3be6451778",
        ),
        (
            BlockCipher::Aria256,
            KEY32.to_string(),
            "00112233445566778899aabbccddeeff",
            "f92bd7c79fb72e2f2b8f80c1972d24fc",
        ),
        (
            BlockCipher::Seed,
            "00".repeat(16),
            "000102030405060708090a0b0c0d0e0f",
            "5ebac6e0054e166819aff1cc6d346cdb",
        ),
    ] {
        let key = bytes(&key);
        let encrypted = cbc(cipher, Mode::Encrypt, &key, &[0; 16], &bytes(plaintext)).unwrap();
        assert_eq!(hex::encode(&encrypted), ciphertext, "{cipher:?}");
        let decrypted = cbc(cipher, Mode::Decrypt, &key, &[0; 16], &encrypted).unwrap();
        assert_eq!(hex::encode(decrypted), plaintext, "{cipher:?}");
    }
}

/// Two-block CBC against OpenSSL 3 (`openssl enc -<cipher>-cbc -nopad`,
/// SEED from the legacy provider): the chaining matches OpenSSL's.
#[test]
fn cbc_chaining_matches_openssl() {
    for (cipher, key, ciphertext) in [
        (
            BlockCipher::Camellia128,
            KEY16,
            "a627ec0acb2be9736a0cbd7ec0183b4f0b05bdbab31e9d4d3cff742173719c28",
        ),
        (
            BlockCipher::Camellia256,
            KEY32,
            "c6385818672013beb2cbdad1b4032261060d9c06e12941c00299b73dfe3a2671",
        ),
        (
            BlockCipher::Aria128,
            KEY16,
            "5bf8dd6242290b27d0590955af38a31016928012203b2a39f7ef6aafc656e553",
        ),
        (
            BlockCipher::Aria256,
            KEY32,
            "81f32618bc2779969d0fcb6f41d086e1e62cccbce30e9e058247800add7f3f08",
        ),
        (
            BlockCipher::Seed,
            KEY16,
            "7598bbf2cb074a5204f4d9df255da398a4cf2c81f0536ff1754b55adc988d0da",
        ),
    ] {
        let (key, iv) = (bytes(key), bytes(IV));
        let encrypted = cbc(cipher, Mode::Encrypt, &key, &iv, &bytes(PLAINTEXT)).unwrap();
        assert_eq!(hex::encode(&encrypted), ciphertext, "{cipher:?}");
        let decrypted = cbc(cipher, Mode::Decrypt, &key, &iv, &encrypted).unwrap();
        assert_eq!(hex::encode(decrypted), PLAINTEXT, "{cipher:?}");
    }
}

#[test]
fn bad_keys_ivs_and_lengths_are_errors() {
    for cipher in [
        BlockCipher::Camellia128,
        BlockCipher::Camellia256,
        BlockCipher::Aria128,
        BlockCipher::Aria256,
        BlockCipher::Seed,
    ] {
        let error = cbc(cipher, Mode::Encrypt, &[0; 15], &[0; 16], &[0; 16]).unwrap_err();
        assert!(
            error.to_string().contains("invalid key length 15"),
            "{error}"
        );
    }
    let key = [0; 16];
    let error = cbc(BlockCipher::Seed, Mode::Encrypt, &key, &[0; 8], &[0; 16]).unwrap_err();
    assert!(error.to_string().contains("invalid IV length 8"), "{error}");
    let error = cbc(BlockCipher::Seed, Mode::Decrypt, &key, &[0; 16], &[0; 24]).unwrap_err();
    assert!(
        error.to_string().contains("24 bytes is not whole blocks"),
        "{error}"
    );
    for cipher in [
        BlockCipher::Aes128,
        BlockCipher::Aes256,
        BlockCipher::TripleDes,
    ] {
        let error = cbc(cipher, Mode::Encrypt, &[0; 32], &[0; 16], &[0; 16]).unwrap_err();
        assert!(
            error.to_string().contains("is encrypted by OpenSSL"),
            "{error}"
        );
    }
}
