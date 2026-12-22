use super::*;
use crate::constants::CONTENT_TYPE_ALERT;
use crate::vulnerabilities::poodle::cbc_suites::CBC_SUITES;
use crate::vulnerabilities::poodle::test_servers::{AfterHandshake, spawn_server};
use crate::vulnerabilities::test_support::legacy_cipher_acceptor;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use std::time::Duration;

fn suite(name: &str) -> &'static CbcSuite {
    CBC_SUITES.iter().find(|suite| suite.name == name).unwrap()
}

fn keys(protocol: CbcProtocol, name: &str) -> SessionKeys {
    SessionKeys::derive(protocol, suite(name), &[7u8; 48], &[9u8; 64]).unwrap()
}

/// The PRF must match OpenSSL's own: an RFC 5705 exporter is
/// PRF(master_secret, label, client_random + server_random).
#[test]
fn prf_matches_openssl_exporter_for_tls12_and_tls11() {
    for (version, cipher) in [
        (SslVersion::TLS1_2, "ECDHE-ECDSA-AES128-SHA"),
        (SslVersion::TLS1_2, "ECDHE-ECDSA-AES256-SHA384"),
        (SslVersion::TLS1_1, "ECDHE-ECDSA-AES256-SHA"),
    ] {
        let (addr, _) = spawn_server(
            legacy_cipher_acceptor(version, cipher),
            1,
            AfterHandshake::Hold(Duration::from_millis(200)),
        );
        let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
        builder.set_verify(SslVerifyMode::NONE);
        builder.set_security_level(0);
        builder.set_min_proto_version(Some(version)).unwrap();
        builder.set_cipher_list(cipher).unwrap();
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let tls = builder.build().connect("localhost", stream).unwrap();
        let ssl = tls.ssl();

        let mut master = [0u8; 48];
        let master_len = ssl.session().unwrap().master_key(&mut master);
        let mut seed = [0u8; 64];
        ssl.client_random(&mut seed[..32]);
        ssl.server_random(&mut seed[32..]);
        let mut expected = [0u8; 40];
        ssl.export_keying_material(&mut expected, "EXPERIMENTAL cr", None)
            .unwrap();

        let name = ssl.current_cipher().unwrap().standard_name().unwrap();
        let protocol = match version {
            SslVersion::TLS1_2 => CbcProtocol::Tls12,
            _ => CbcProtocol::Tls11,
        };
        let digest = tls12_prf(protocol, suite(name));
        let derived = prf(digest, &master[..master_len], b"EXPERIMENTAL cr", &seed, 40).unwrap();
        assert_eq!(derived, expected, "{cipher} over {version:?}");
    }
}

#[test]
fn key_block_is_sliced_per_protocol() {
    let tls12 = keys(CbcProtocol::Tls12, "TLS_RSA_WITH_AES_128_CBC_SHA");
    let block = prf(
        Some(MessageDigest::sha256()),
        &[7u8; 48],
        b"key expansion",
        &[9u8; 64],
        72,
    )
    .unwrap();
    assert_eq!(tls12.client_mac_key, block[..20]);
    assert_eq!(tls12.client_key, block[40..56]);
    assert_eq!(tls12.server_key, block[56..72]);
    assert!(tls12.client_iv.is_empty() && tls12.server_iv.is_empty());

    // TLS 1.0 3DES: 24-byte keys and 8-byte IVs after them.
    let tls10 = keys(CbcProtocol::Tls10, "TLS_RSA_WITH_3DES_EDE_CBC_SHA");
    let block = prf(None, &[7u8; 48], b"key expansion", &[9u8; 64], 104).unwrap();
    assert_eq!(tls10.client_key, block[40..64]);
    assert_eq!(tls10.server_key, block[64..88]);
    assert_eq!(tls10.client_iv, block[88..96]);
    assert_eq!(tls10.server_iv, block[96..104]);
    assert_eq!(tls10.block_len(), 8);
}

/// Records decrypt to their plaintext with the receiver's view of the IV:
/// the explicit IV for TLS 1.1/1.2, the chained one for TLS 1.0.
#[test]
fn sealed_records_decrypt_with_the_expected_iv() {
    for (protocol, name) in [
        (CbcProtocol::Tls12, "TLS_RSA_WITH_AES_256_CBC_SHA256"),
        (CbcProtocol::Tls11, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
        (CbcProtocol::Tls10, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
        (CbcProtocol::Tls10, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
    ] {
        let mut sender = keys(protocol, name);
        let mut receiver_iv = sender.client_iv.clone();
        let block = sender.block_len();
        for round in 0..2u8 {
            let plaintext = sender.protect(round.into(), 23, &[round; 21]).unwrap();
            assert_eq!(plaintext.len() % block, 0);
            assert_eq!(
                *plaintext.last().unwrap() as usize + 1,
                plaintext.len() - 21 - sender.suite.mac.len()
            );
            let record = sender.encrypt_record(&plaintext).unwrap();
            assert_eq!(
                &record[..3],
                &[23, protocol.version()[0], protocol.version()[1]]
            );
            let fragment = &record[5..];
            let (iv, ciphertext) = match protocol.implicit_iv() {
                true => (receiver_iv.clone(), fragment),
                false => (fragment[..block].to_vec(), &fragment[block..]),
            };
            let decrypted = cbc(
                sender.suite.cipher,
                Mode::Decrypt,
                &sender.client_key,
                &iv,
                ciphertext,
            )
            .unwrap();
            assert_eq!(decrypted, plaintext, "{name} over {protocol:?}");
            receiver_iv = ciphertext[ciphertext.len() - block..].to_vec();
        }
    }
}

/// The server side, with the client and server keys swapped.
fn server_fragment(keys: &SessionKeys, iv: &[u8], plaintext: &[u8]) -> Vec<u8> {
    cbc(
        keys.suite.cipher,
        Mode::Encrypt,
        &keys.server_key,
        iv,
        plaintext,
    )
    .unwrap()
}

#[test]
fn server_records_are_opened_and_alerts_decrypted() {
    // TLS 1.2: explicit IV per record.
    let mut tls12 = keys(CbcProtocol::Tls12, "TLS_RSA_WITH_AES_128_CBC_SHA");
    let mut alert = vec![2, 20];
    alert.extend([0u8; 30]);
    let iv = [3u8; 16];
    let fragment = [&iv[..], &server_fragment(&tls12, &iv, &alert)].concat();
    assert_eq!(tls12.alert_description(&fragment).unwrap(), Some(20));
    // Plaintext alerts carry the description directly.
    assert_eq!(tls12.alert_description(&[2, 40]).unwrap(), Some(40));
    // Truncated or unaligned fragments cannot be decrypted.
    assert_eq!(tls12.alert_description(&[0u8; 16]).unwrap(), None);
    assert_eq!(tls12.alert_description(&[0u8; 33]).unwrap(), None);

    // TLS 1.0: the first record uses server_write_IV, the next one the last
    // ciphertext block of the first.
    let mut tls10 = keys(CbcProtocol::Tls10, "TLS_RSA_WITH_3DES_EDE_CBC_SHA");
    let first = server_fragment(&tls10, &tls10.server_iv.clone(), &[1u8; 24]);
    let second = server_fragment(&tls10, &first[16..], &alert);
    assert_eq!(tls10.open_server(&first).unwrap(), Some(vec![1u8; 24]));
    assert_eq!(tls10.alert_description(&second).unwrap(), Some(20));
    assert_eq!(tls10.open_server(&[0u8; 4]).unwrap(), None);
}

#[test]
fn the_crafted_record_mac_uses_sequence_number_one() {
    let keys = keys(CbcProtocol::Tls12, "TLS_RSA_WITH_AES_128_CBC_SHA");
    assert_eq!(
        keys.record_mac(b"data").unwrap(),
        keys.mac(1, crate::constants::CONTENT_TYPE_APPLICATION_DATA, b"data")
            .unwrap()
    );
    assert_ne!(
        keys.record_mac(b"data").unwrap(),
        keys.mac(1, CONTENT_TYPE_ALERT, b"data").unwrap()
    );
}

/// Every block cipher encrypts whatever the linked OpenSSL provides, and the
/// key and block lengths match OpenSSL's where it has the cipher.
#[test]
fn every_block_cipher_round_trips() {
    for cipher in [
        BlockCipher::Aes128,
        BlockCipher::Aes256,
        BlockCipher::TripleDes,
        BlockCipher::Camellia128,
        BlockCipher::Camellia256,
        BlockCipher::Aria128,
        BlockCipher::Aria256,
        BlockCipher::Seed,
    ] {
        let key = vec![7u8; cipher.key_len()];
        let iv = vec![9u8; cipher.block_len()];
        let plaintext = vec![3u8; 2 * cipher.block_len()];
        let encrypted = cbc(cipher, Mode::Encrypt, &key, &iv, &plaintext).unwrap();
        assert_ne!(encrypted, plaintext, "{cipher:?}");
        assert_eq!(
            cbc(cipher, Mode::Decrypt, &key, &iv, &encrypted).unwrap(),
            plaintext
        );
        let nid = match cipher {
            BlockCipher::Camellia128 => Some(openssl::nid::Nid::CAMELLIA_128_CBC),
            BlockCipher::Camellia256 => Some(openssl::nid::Nid::CAMELLIA_256_CBC),
            BlockCipher::Seed => Some(openssl::nid::Nid::SEED_CBC),
            _ => None,
        };
        // Where the linked OpenSSL has the cipher, it agrees with the Rust one.
        if let Some(openssl) = nid.and_then(openssl::symm::Cipher::from_nid) {
            let reference = openssl::symm::encrypt(openssl, &key, Some(&iv), &plaintext).unwrap();
            assert_eq!(encrypted, reference[..plaintext.len()], "{cipher:?}");
        }
        if let Some(openssl) = cipher.openssl() {
            assert_eq!(openssl.key_len(), cipher.key_len(), "{cipher:?}");
            assert_eq!(openssl.block_size(), cipher.block_len(), "{cipher:?}");
        }
    }
}
