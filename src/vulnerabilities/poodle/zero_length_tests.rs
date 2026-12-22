use super::*;
use crate::vulnerabilities::test_support::{
    legacy_cipher_acceptor, localhost_target, tls12_acceptor,
};
use openssl::ssl::SslAcceptor;
use std::net::{SocketAddr, TcpListener};

/// What the in-process server does after the handshake.
#[derive(Clone, Copy)]
enum AfterHandshake {
    /// Read records until an error, then drop the connection.
    ReadThenClose,
    /// Keep the connection open without reading for this long.
    Hold(Duration),
}

/// Serve `connections` TLS connections on a loopback port.
fn spawn_server(acceptor: SslAcceptor, connections: usize, after: AfterHandshake) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for _ in 0..connections {
            let (socket, _) = listener.accept().unwrap();
            let Ok(mut tls) = acceptor.accept(socket) else {
                continue;
            };
            match after {
                AfterHandshake::ReadThenClose => {
                    let mut buf = [0u8; 256];
                    while tls.ssl_read(&mut buf).is_ok() {}
                }
                AfterHandshake::Hold(duration) => std::thread::sleep(duration),
            }
        }
    });
    addr
}

/// Complete a client handshake with the probe's connector settings.
fn client_handshake(
    addr: SocketAddr,
    suites: ZeroLengthSuites,
) -> openssl::ssl::SslStream<StdTcpStream> {
    let stream = StdTcpStream::connect(addr).unwrap();
    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
    builder.set_verify(SslVerifyMode::NONE);
    builder.set_security_level(0);
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_1))
        .unwrap();
    builder.set_cipher_list(suites.cipher_list()).unwrap();
    builder.set_options(SslOptions::from_bits_retain(SSL_OP_NO_ENCRYPT_THEN_MAC));
    builder.build().connect("localhost", stream).unwrap()
}

#[test]
fn cbc_suite_parses_aes_cbc_names_only() {
    let suite = |key_len, mac_len, prf_sha384| {
        Some(CbcSuite {
            key_len,
            mac_len,
            prf_sha384,
        })
    };
    assert_eq!(
        cbc_suite("TLS_RSA_WITH_AES_128_CBC_SHA"),
        suite(16, 20, false)
    );
    assert_eq!(
        cbc_suite("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"),
        suite(16, 32, false)
    );
    assert_eq!(
        cbc_suite("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"),
        suite(32, 48, true)
    );
    assert_eq!(cbc_suite("TLS_RSA_WITH_AES_128_GCM_SHA256"), None);
    assert_eq!(cbc_suite("TLS_RSA_WITH_AES_256_CBC_MD5"), None);
    assert_eq!(cbc_suite("TLS_AES_128_GCM_SHA256"), None);
}

#[test]
fn plaintext_is_mac_plus_block_aligned_padding() {
    for mac_len in [20, 32, 48] {
        let valid = zero_length_plaintext(mac_len, true);
        assert_eq!(valid.len() % 16, 0);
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

/// The PRF must match OpenSSL's own: an RFC 5705 exporter is
/// PRF(master_secret, label, client_random + server_random).
#[test]
fn prf_matches_openssl_exporter_for_tls12_and_tls11() {
    let cases = [
        (
            SslVersion::TLS1_2,
            "ECDHE-ECDSA-AES128-SHA",
            ZeroLengthSuites::AnyAesCbc,
        ),
        (
            SslVersion::TLS1_2,
            "ECDHE-ECDSA-AES256-SHA384",
            ZeroLengthSuites::Sha384,
        ),
        (
            SslVersion::TLS1_1,
            "ECDHE-ECDSA-AES256-SHA",
            ZeroLengthSuites::AnyAesCbc,
        ),
    ];
    for (version, cipher, suites) in cases {
        let addr = spawn_server(
            legacy_cipher_acceptor(version, cipher),
            1,
            AfterHandshake::Hold(Duration::from_millis(200)),
        );
        let tls = client_handshake(addr, suites);
        let ssl = tls.ssl();
        assert_eq!(ssl.version2(), Some(version));

        let mut master = [0u8; 48];
        let master_len = ssl.session().unwrap().master_key(&mut master);
        let mut seed = [0u8; 64];
        ssl.client_random(&mut seed[..32]);
        ssl.server_random(&mut seed[32..]);
        let mut expected = [0u8; 40];
        ssl.export_keying_material(&mut expected, "EXPERIMENTAL cr", None)
            .unwrap();

        let suite = cbc_suite(ssl.current_cipher().unwrap().standard_name().unwrap()).unwrap();
        let digest = (version == SslVersion::TLS1_2).then(|| match suite.prf_sha384 {
            true => MessageDigest::sha384(),
            false => MessageDigest::sha256(),
        });
        let derived = prf(digest, &master[..master_len], b"EXPERIMENTAL cr", &seed, 40).unwrap();
        assert_eq!(derived, expected, "{cipher} over {version:?}");
    }
}

#[test]
fn crafted_record_decrypts_to_the_requested_padding() {
    let master = [7u8; 48];
    let randoms = [9u8; 64];
    let keys = SessionKeys {
        tls12: true,
        standard_name: Some("TLS_RSA_WITH_AES_128_CBC_SHA"),
        master: &master,
        randoms: &randoms,
    };
    let key_block = prf(
        Some(MessageDigest::sha256()),
        &master,
        b"key expansion",
        &randoms,
        56,
    )
    .unwrap();
    for valid_padding in [true, false] {
        let record = build_crafted_record(&keys, valid_padding).unwrap();
        assert_eq!(&record[..5], &[CONTENT_TYPE_APPLICATION_DATA, 3, 3, 0, 48]);
        let iv = &record[5..21];
        let mut crypter = Crypter::new(
            Cipher::aes_128_cbc(),
            Mode::Decrypt,
            &key_block[40..56],
            Some(iv),
        )
        .unwrap();
        crypter.pad(false);
        let mut plaintext = vec![0u8; 64];
        let n = crypter.update(&record[21..], &mut plaintext).unwrap();
        assert_eq!(&plaintext[..n], zero_length_plaintext(20, valid_padding));
    }

    let tls11 = SessionKeys {
        tls12: false,
        standard_name: Some("TLS_RSA_WITH_AES_256_CBC_SHA"),
        ..keys
    };
    assert_eq!(
        &build_crafted_record(&tls11, true).unwrap()[..3],
        &[23, 3, 2]
    );
}

#[test]
fn crafted_record_rejects_unusable_sessions() {
    let randoms = [0u8; 64];
    let no_suite = SessionKeys {
        tls12: true,
        standard_name: None,
        master: &[1u8; 48],
        randoms: &randoms,
    };
    let error = build_crafted_record(&no_suite, true)
        .unwrap_err()
        .to_string();
    assert!(error.contains("no AES-CBC suite (none)"), "{error}");

    let no_master = SessionKeys {
        standard_name: Some("TLS_RSA_WITH_AES_128_CBC_SHA"),
        master: &[],
        ..no_suite
    };
    let error = build_crafted_record(&no_master, true)
        .unwrap_err()
        .to_string();
    assert!(error.contains("no master secret"), "{error}");
}

#[test]
fn alert_records_are_found_after_other_records() {
    assert!(contains_alert_record(&[21, 3, 3, 0, 2, 2, 20]));
    assert!(contains_alert_record(&[
        23, 3, 3, 0, 1, 0xAA, 21, 3, 3, 0, 2, 2, 20
    ]));
    assert!(!contains_alert_record(&[23, 3, 3, 0, 1, 0xAA]));
    assert!(!contains_alert_record(&[23, 3, 3, 0, 9, 0xAA]));
    assert!(!contains_alert_record(&[21, 3]));
}

/// A patched server (OpenSSL 3) rejects both records with an alert and
/// closes the connection.
#[tokio::test]
async fn patched_server_alerts_and_closes_for_both_paddings() {
    let acceptor = legacy_cipher_acceptor(SslVersion::TLS1_2, "ECDHE-ECDSA-AES256-SHA384");
    let addr = spawn_server(acceptor, 2, AfterHandshake::ReadThenClose);
    let target = localhost_target(addr.port());
    for valid_padding in [true, false] {
        let reaction = zero_length_record_reaction(
            &target,
            valid_padding,
            ZeroLengthSuites::Sha384,
            ProbeOptions::default(),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        assert_eq!(
            reaction,
            Some(ZeroLengthReaction {
                alerted: true,
                closed: true
            })
        );
    }
}

#[tokio::test]
async fn silent_open_connection_is_reported_open() {
    let acceptor = legacy_cipher_acceptor(SslVersion::TLS1_1, "ECDHE-ECDSA-AES128-SHA");
    let addr = spawn_server(acceptor, 1, AfterHandshake::Hold(Duration::from_secs(2)));
    let reaction = zero_length_record_reaction(
        &localhost_target(addr.port()),
        true,
        ZeroLengthSuites::AnyAesCbc,
        ProbeOptions::default(),
        Duration::from_millis(300),
    )
    .await
    .unwrap();
    assert_eq!(
        reaction,
        Some(ZeroLengthReaction {
            alerted: false,
            closed: false
        })
    );
}

#[tokio::test]
async fn aead_only_server_has_no_usable_suite() {
    let addr = spawn_server(tls12_acceptor(false), 1, AfterHandshake::ReadThenClose);
    let reaction = zero_length_record_reaction(
        &localhost_target(addr.port()),
        true,
        ZeroLengthSuites::AnyAesCbc,
        ProbeOptions::default(),
        Duration::from_millis(300),
    )
    .await
    .unwrap();
    assert_eq!(reaction, None);
}

#[tokio::test]
async fn handshake_transport_failure_is_an_error() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || drop(listener.accept().unwrap()));
    let error = zero_length_record_reaction(
        &localhost_target(addr.port()),
        true,
        ZeroLengthSuites::AnyAesCbc,
        ProbeOptions::default(),
        Duration::from_millis(300),
    )
    .await
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("zero-length probe handshake failed"),
        "{error}"
    );
}

#[test]
fn no_usable_suite_is_logged() {
    let error = openssl::ssl::Error::from(openssl::error::ErrorStack::get());
    let logs =
        super::super::tests::capture_logs(|| log_no_usable_suite(ZeroLengthSuites::Sha384, &error));
    assert!(
        logs.contains("vulnerability.poodle.openssl_0length.no_usable_suite"),
        "{logs}"
    );
    assert!(logs.contains("Sha384"), "{logs}");
}

#[tokio::test]
async fn probe_negotiates_starttls_and_sends_the_sni_override() {
    let (addr, captured) =
        crate::vulnerabilities::test_support::spawn_smtp_starttls_sni_capture().await;
    let options = ProbeOptions {
        starttls: Some(crate::starttls::StarttlsProtocol::SMTP),
        sni_hostname: Some("vhost.example"),
        ..ProbeOptions::default()
    };
    let outcome = zero_length_record_reaction(
        &crate::vulnerabilities::test_support::sni_capture_target(addr),
        true,
        ZeroLengthSuites::Sha384,
        options,
        Duration::from_millis(300),
    )
    .await;
    assert_eq!(captured.await.unwrap().as_deref(), Some("vhost.example"));
    // The capture server drops the connection after the ClientHello.
    assert!(outcome.is_err());
}
