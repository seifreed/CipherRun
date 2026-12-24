use super::*;
use crate::ciphers::tester::{CipherCounts, CipherOrder};
use crate::protocols::groups::KeyExchangeGroup;

fn supported(protocol: Protocol) -> ProtocolTestResult {
    ProtocolTestResult {
        protocol,
        supported: true,
        inconclusive: false,
        preferred: false,
        ciphers_count: 0,
        handshake_time_ms: None,
        heartbeat_enabled: None,
        session_resumption_caching: None,
        session_resumption_tickets: None,
        secure_renegotiation: None,
    }
}

fn suite(encryption: &str, bits: u16, key_exchange: &str, export: bool) -> CipherSuite {
    CipherSuite {
        hexcode: "0000".to_string(),
        openssl_name: format!("{key_exchange}-{encryption}"),
        iana_name: format!("TLS_{key_exchange}_WITH_{encryption}"),
        protocol: "TLSv1.2".to_string(),
        key_exchange: key_exchange.to_string(),
        authentication: if key_exchange == "DH-anon" {
            "None".to_string()
        } else {
            "RSA".to_string()
        },
        encryption: encryption.to_string(),
        mac: "AEAD".to_string(),
        bits,
        export,
    }
}

fn ciphers(suites: Vec<CipherSuite>) -> HashMap<Protocol, ProtocolCipherSummary> {
    HashMap::from([(
        Protocol::TLS12,
        ProtocolCipherSummary {
            protocol: Protocol::TLS12,
            supported_ciphers: suites,
            server_ordered: false,
            cipher_order: CipherOrder::Client,
            server_preference: Vec::new(),
            preferred_cipher: None,
            counts: CipherCounts::default(),
            avg_handshake_time_ms: None,
            failed_probes: 0,
        },
    )])
}

#[test]
fn protocol_score_averages_best_and_worst_protocol() {
    let score = |list: &[Protocol]| {
        protocol_score(&list.iter().copied().map(supported).collect::<Vec<_>>())
    };
    assert_eq!(score(&[Protocol::TLS12, Protocol::TLS13]), 100);
    assert_eq!(score(&[Protocol::TLS10, Protocol::TLS12]), 95);
    assert_eq!(score(&[Protocol::TLS11, Protocol::TLS13]), 97);
    assert_eq!(score(&[Protocol::SSLv3, Protocol::TLS12]), 90);
    assert_eq!(score(&[Protocol::SSLv2, Protocol::TLS12]), 50);
    assert_eq!(score(&[Protocol::SSLv3]), 80);
    // QUIC carries TLS 1.3 and has no row of its own; nothing supported
    // leaves nothing to lower.
    assert_eq!(score(&[Protocol::QUIC, Protocol::TLS10]), 90);
    assert_eq!(score(&[]), 100);
    let mut unsupported = supported(Protocol::SSLv2);
    unsupported.supported = false;
    assert_eq!(
        protocol_score(&[unsupported, supported(Protocol::TLS12)]),
        100
    );
}

#[test]
fn cipher_score_averages_strongest_and_weakest_cipher() {
    let score = |list: Vec<CipherSuite>| cipher_strength_score(&ciphers(list));
    let aes128 = suite("AESGCM", 128, "ECDH", false);
    let aes256 = suite("AESGCM", 256, "ECDH", false);
    assert_eq!(score(vec![aes128.clone(), aes256.clone()]), 90);
    assert_eq!(score(vec![aes256.clone()]), 100);
    assert_eq!(score(vec![aes128.clone()]), 80);
    // 3DES is the guide's 168-bit example of the < 256 row.
    assert_eq!(
        score(vec![aes256.clone(), suite("3DES", 168, "RSA", false)]),
        90
    );
    assert_eq!(
        score(vec![aes256.clone(), suite("DES", 56, "RSA", false)]),
        60
    );
    assert_eq!(
        score(vec![aes256.clone(), suite("NULL", 0, "RSA", false)]),
        50
    );
    assert_eq!(
        score(vec![aes256.clone(), suite("Unknown", 0, "RSA", false)]),
        50
    );
    assert_eq!(score(Vec::new()), 100);
}

#[test]
fn key_exchange_score_follows_the_weakest_key_size() {
    let suites = ciphers(vec![suite("AESGCM", 128, "ECDH", false)]);
    let score = |certificate_key_bits, dh_bits, group_bits| {
        key_exchange_score(
            &suites,
            &KeyExchangeSizes {
                certificate_key_bits,
                dh_bits,
                group_bits,
                debian_weak_key: false,
            },
        )
    };
    assert_eq!(score(None, None, None), 100);
    assert_eq!(score(Some(2048), None, None), 90);
    assert_eq!(score(Some(4096), None, None), 100);
    assert_eq!(score(Some(4096), Some(1024), None), 80);
    assert_eq!(score(Some(4096), None, Some(3072)), 90);
    assert_eq!(score(Some(1024), None, None), 80);
    assert_eq!(score(Some(768), None, None), 40);
    assert_eq!(score(Some(384), None, None), 20);
}

#[test]
fn anonymous_and_export_key_exchange_rows() {
    let sizes = KeyExchangeSizes {
        certificate_key_bits: Some(4096),
        ..KeyExchangeSizes::default()
    };
    let anonymous = ciphers(vec![suite("AESGCM", 128, "DH-anon", false)]);
    assert_eq!(key_exchange_score(&anonymous, &sizes), 0);
    let export = ciphers(vec![suite("RC4", 40, "RSA", true)]);
    assert_eq!(key_exchange_score(&export, &sizes), 40);
    let weak = KeyExchangeSizes {
        certificate_key_bits: Some(384),
        ..KeyExchangeSizes::default()
    };
    assert_eq!(key_exchange_score(&export, &weak), 20);
}

fn certificate(algorithm: &str, bits: Option<usize>) -> CertificateInfo {
    CertificateInfo {
        public_key_algorithm: algorithm.to_string(),
        public_key_size: bits,
        ..CertificateInfo::default()
    }
}

fn group(group_type: GroupType, bits: u16, supported: bool) -> KeyExchangeGroup {
    KeyExchangeGroup {
        name: format!("{group_type:?}{bits}"),
        iana_value: 0,
        group_type,
        bits,
        supported,
        quantum_vulnerable: true,
    }
}

#[test]
fn sizes_are_rsa_equivalents_of_the_measurements() {
    let sizes = |cert: &CertificateInfo| {
        KeyExchangeSizes::from_measurements(Some(cert), None, None).certificate_key_bits
    };
    assert_eq!(sizes(&certificate("rsaEncryption", Some(2048))), Some(2048));
    assert_eq!(sizes(&certificate("dsaEncryption", Some(1024))), Some(1024));
    assert_eq!(sizes(&certificate("id-ecPublicKey", Some(256))), Some(3072));
    assert_eq!(sizes(&certificate("id-ecPublicKey", Some(384))), Some(7680));
    assert_eq!(
        sizes(&certificate("id-ecPublicKey", Some(521))),
        Some(15360)
    );
    assert_eq!(sizes(&certificate("id-ecPublicKey", Some(224))), Some(2048));
    assert_eq!(sizes(&certificate("id-ecPublicKey", Some(192))), Some(1024));
    assert_eq!(sizes(&certificate("id-ecPublicKey", Some(112))), Some(512));
    assert_eq!(sizes(&certificate("ed25519", Some(256))), Some(3072));
    assert_eq!(sizes(&certificate("ML-DSA-65", Some(1952))), None);
    assert_eq!(sizes(&certificate("1.2.3.4", Some(256))), None);
    assert_eq!(sizes(&certificate("rsaEncryption", None)), None);

    let groups = GroupEnumerationResult {
        groups: vec![
            group(GroupType::EllipticCurve, 253, true),
            group(GroupType::EllipticCurve, 384, true),
            group(GroupType::EllipticCurve, 192, false),
            group(GroupType::PostQuantum, 768, true),
        ],
        measured: true,
        details: String::new(),
    };
    let measured = KeyExchangeSizes::from_measurements(
        None,
        Some(&DhGroupSize::Measured { bits: 1024 }),
        Some(&groups),
    );
    assert_eq!(
        measured,
        KeyExchangeSizes {
            certificate_key_bits: None,
            dh_bits: Some(1024),
            group_bits: Some(3072),
            debian_weak_key: false,
        }
    );
    let ffdhe = GroupEnumerationResult {
        groups: vec![group(GroupType::FiniteField, 2048, true)],
        measured: true,
        details: String::new(),
    };
    let undetermined = KeyExchangeSizes::from_measurements(
        None,
        Some(&DhGroupSize::Undetermined {
            reason: "no DHE".to_string(),
        }),
        Some(&ffdhe),
    );
    assert_eq!(undetermined.dh_bits, None);
    assert_eq!(undetermined.group_bits, Some(2048));
}

#[test]
fn overall_score_weights_the_categories() {
    assert_eq!(overall_score(100, 100, 100), 100);
    assert_eq!(overall_score(100, 90, 90), 93);
    assert_eq!(overall_score(95, 90, 60), 79);
    assert_eq!(overall_score(0, 0, 0), 0);
}

#[test]
fn a_debian_weak_leaf_key_scores_zero() {
    // Table 4: "Weak key (Debian OpenSSL flaw)" 0, whatever its size.
    let weak = CertificateInfo {
        debian_weak_key: Some(true),
        ..certificate("rsaEncryption", Some(2048))
    };
    let sizes = KeyExchangeSizes::from_measurements(Some(&weak), None, None);
    assert!(sizes.debian_weak_key);
    let suites = ciphers(vec![suite("AESGCM", 128, "ECDH", false)]);
    assert_eq!(key_exchange_score(&suites, &sizes), 0);

    for checked in [Some(false), None] {
        let cert = CertificateInfo {
            debian_weak_key: checked,
            ..certificate("rsaEncryption", Some(2048))
        };
        let sizes = KeyExchangeSizes::from_measurements(Some(&cert), None, None);
        assert!(!sizes.debian_weak_key);
        assert_eq!(key_exchange_score(&suites, &sizes), 90);
    }
}
