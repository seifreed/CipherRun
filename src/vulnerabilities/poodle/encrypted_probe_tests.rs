use super::*;
use crate::vulnerabilities::poodle::MalformedRecordType;
use crate::vulnerabilities::poodle::network_probes::ProbeBackend;
use crate::vulnerabilities::test_support::{
    legacy_cipher_acceptor, localhost_target, tls12_acceptor,
};
use openssl::ssl::SslAcceptor;
use std::net::{SocketAddr, TcpListener};
use std::sync::mpsc;

/// What the in-process server does after the handshake.
#[derive(Clone, Copy)]
enum AfterHandshake {
    /// Read records until an error, then drop the connection.
    ReadThenClose,
    /// Keep the connection open without reading for this long.
    Hold(Duration),
}

/// Serve `connections` TLS connections on a loopback port; whatever the
/// server application reads is sent to the returned channel.
fn spawn_server(
    acceptor: SslAcceptor,
    connections: usize,
    after: AfterHandshake,
) -> (SocketAddr, mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for _ in 0..connections {
            let (socket, _) = listener.accept().unwrap();
            let Ok(mut tls) = acceptor.accept(socket) else {
                continue;
            };
            match after {
                AfterHandshake::ReadThenClose => {
                    let mut buf = [0u8; 512];
                    while let Ok(n) = tls.ssl_read(&mut buf) {
                        let _ = sender.send(buf[..n].to_vec());
                    }
                }
                AfterHandshake::Hold(duration) => std::thread::sleep(duration),
            }
        }
    });
    (addr, receiver)
}

/// Complete a client handshake with the probe's connector settings.
fn client_handshake(addr: SocketAddr, suites: CbcSuites) -> openssl::ssl::SslStream<StdTcpStream> {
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

/// Keys of a synthetic TLS 1.2 AES-128-CBC-SHA session.
fn synthetic_keys() -> SessionKeys {
    SessionKeys::derive(&SessionSecrets {
        tls12: true,
        standard_name: Some("TLS_RSA_WITH_AES_128_CBC_SHA"),
        master: &[7u8; 48],
        randoms: &[9u8; 64],
    })
    .unwrap()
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

/// The PRF must match OpenSSL's own: an RFC 5705 exporter is
/// PRF(master_secret, label, client_random + server_random).
#[test]
fn prf_matches_openssl_exporter_for_tls12_and_tls11() {
    let cases = [
        (
            SslVersion::TLS1_2,
            "ECDHE-ECDSA-AES128-SHA",
            CbcSuites::AnyAesCbc,
        ),
        (
            SslVersion::TLS1_2,
            "ECDHE-ECDSA-AES256-SHA384",
            CbcSuites::Sha384,
        ),
        (
            SslVersion::TLS1_1,
            "ECDHE-ECDSA-AES256-SHA",
            CbcSuites::AnyAesCbc,
        ),
    ];
    for (version, cipher, suites) in cases {
        let (addr, _) = spawn_server(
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
fn session_keys_slice_the_key_block() {
    let keys = synthetic_keys();
    let block = prf(
        Some(MessageDigest::sha256()),
        &[7u8; 48],
        b"key expansion",
        &[9u8; 64],
        72,
    )
    .unwrap();
    assert_eq!(keys.client_mac_key, block[..20]);
    assert_eq!(keys.client_key, block[40..56]);
    assert_eq!(keys.server_key, block[56..72]);
    assert_eq!(keys.suite.mac_len, 20);
    assert_eq!(keys.suite.mac_digest().size(), 20);
    let sha256 = CbcSuite {
        key_len: 16,
        mac_len: 32,
        prf_sha384: false,
    };
    assert_eq!(sha256.mac_digest().size(), 32);
    let sha384 = CbcSuite {
        key_len: 32,
        mac_len: 48,
        prf_sha384: true,
    };
    assert_eq!(sha384.mac_digest().size(), 48);

    let tls11 = SessionKeys::derive(&SessionSecrets {
        tls12: false,
        standard_name: Some("TLS_RSA_WITH_AES_256_CBC_SHA384"),
        master: &[7u8; 48],
        randoms: &[9u8; 64],
    })
    .unwrap();
    assert_eq!(tls11.server_key.len(), 32);
    assert_eq!(&tls11.encrypt_record(&[0u8; 16]).unwrap()[..3], &[23, 3, 2]);
}

#[test]
fn encrypted_record_decrypts_to_the_plaintext() {
    let keys = synthetic_keys();
    let plaintext: Vec<u8> = (0..48).collect();
    let record = keys.encrypt_record(&plaintext).unwrap();
    assert_eq!(&record[..5], &[CONTENT_TYPE_APPLICATION_DATA, 3, 3, 0, 64]);
    let decrypted = aes_cbc(
        Mode::Decrypt,
        &keys.client_key,
        &record[5..21],
        &record[21..],
    )
    .unwrap();
    assert_eq!(decrypted, plaintext);
}

#[test]
fn session_keys_reject_unusable_sessions() {
    let randoms = [0u8; 64];
    let no_suite = SessionSecrets {
        tls12: true,
        standard_name: None,
        master: &[1u8; 48],
        randoms: &randoms,
    };
    let error = SessionKeys::derive(&no_suite).unwrap_err().to_string();
    assert!(error.contains("no AES-CBC suite (none)"), "{error}");

    let no_master = SessionSecrets {
        standard_name: Some("TLS_RSA_WITH_AES_128_CBC_SHA"),
        master: &[],
        ..no_suite
    };
    let error = SessionKeys::derive(&no_master).unwrap_err().to_string();
    assert!(error.contains("no master secret"), "{error}");
}

#[test]
fn alert_descriptions_are_decrypted_with_the_server_key() {
    let keys = synthetic_keys();
    // Encrypted bad_record_mac alert: level, description, MAC, padding.
    let mut plaintext = vec![2, 20];
    plaintext.extend([0u8; 20]);
    plaintext.extend([9u8; 10]);
    let iv = [3u8; 16];
    let mut fragment = iv.to_vec();
    fragment.extend(aes_cbc(Mode::Encrypt, &keys.server_key, &iv, &plaintext).unwrap());
    assert_eq!(keys.alert_description(&fragment).unwrap(), Some(20));
    // Plaintext alerts carry the description directly.
    assert_eq!(keys.alert_description(&[2, 40]).unwrap(), Some(40));
    // Truncated or unaligned fragments cannot be decrypted.
    assert_eq!(keys.alert_description(&[0u8; 16]).unwrap(), None);
    assert_eq!(keys.alert_description(&[0u8; 33]).unwrap(), None);

    let mut stream = fragment_records(&[(CONTENT_TYPE_APPLICATION_DATA, &[0xAA])]);
    stream.extend(fragment_records(&[(CONTENT_TYPE_ALERT, &fragment)]));
    stream.extend(fragment_records(&[(CONTENT_TYPE_ALERT, &[2, 40])]));
    let reaction = classify_records(&stream, &keys).unwrap();
    assert_eq!(
        reaction,
        RecordReaction {
            alerted: true,
            alert_description: Some(20),
            app_data: true,
            closed: false,
        }
    );
    // Truncated trailing records are classified by their type only.
    let truncated = [CONTENT_TYPE_ALERT, 3, 3, 0, 40, 1];
    let reaction = classify_records(&truncated, &keys).unwrap();
    assert!(reaction.alerted && reaction.alert_description.is_none());
    assert_eq!(
        classify_records(&[0x16, 3, 3, 0, 1, 0], &keys).unwrap(),
        RecordReaction {
            alerted: false,
            alert_description: None,
            app_data: false,
            closed: false,
        }
    );
}

fn fragment_records(records: &[(u8, &[u8])]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (content_type, fragment) in records {
        bytes.extend([*content_type, 3, 3]);
        bytes.extend((fragment.len() as u16).to_be_bytes());
        bytes.extend(*fragment);
    }
    bytes
}

/// A record built with the derived MAC key, sequence number 1 and valid
/// padding is accepted by OpenSSL: the MAC and key derivation are right, so
/// the oracle vectors differ from a valid record only in their defect.
#[test]
fn well_formed_record_with_the_derived_mac_is_accepted() {
    for (version, cipher) in [
        (SslVersion::TLS1_2, "ECDHE-ECDSA-AES128-SHA"),
        (SslVersion::TLS1_2, "ECDHE-ECDSA-AES256-SHA384"),
        (SslVersion::TLS1_1, "ECDHE-ECDSA-AES256-SHA"),
    ] {
        let (addr, received) = spawn_server(
            legacy_cipher_acceptor(version, cipher),
            1,
            AfterHandshake::ReadThenClose,
        );
        let mut tls = client_handshake(addr, CbcSuites::AnyAesCbc);
        let keys = session_keys(tls.ssl()).unwrap();
        let request = application_request("localhost", false, keys.suite.mac_len);
        let mut plaintext = super::super::record_builder::oracle_plaintext(
            MalformedRecordType::ValidMacOnly,
            &request,
            &keys.record_mac(&request).unwrap(),
        );
        let padding_start = plaintext.len() - 16;
        plaintext[padding_start..].fill(15);
        let record = keys.encrypt_record(&plaintext).unwrap();
        tls.get_mut().write_all(&record).unwrap();
        assert_eq!(
            received.recv_timeout(Duration::from_secs(5)).unwrap(),
            request,
            "{cipher} over {version:?}"
        );
    }
}

/// A patched server (OpenSSL 3) rejects every crafted record with an
/// encrypted bad_record_mac alert and closes the connection.
#[tokio::test]
async fn patched_server_answers_every_vector_with_bad_record_mac() {
    let records = [
        CraftedRecord::ZeroLength {
            valid_padding: true,
        },
        CraftedRecord::ZeroLength {
            valid_padding: false,
        },
        CraftedRecord::Oracle(MalformedRecordType::ValidMacOnly),
        CraftedRecord::Oracle(MalformedRecordType::ValidPaddingOnly),
        CraftedRecord::Oracle(MalformedRecordType::BothInvalid),
    ];
    let acceptor = legacy_cipher_acceptor(SslVersion::TLS1_2, "ECDHE-ECDSA-AES256-SHA384");
    let (addr, _) = spawn_server(acceptor, records.len(), AfterHandshake::ReadThenClose);
    let target = localhost_target(addr.port());
    for record in records {
        let observation = super::super::network_probes::NetworkProbeBackend
            .crafted_record_reaction(
                &target,
                record,
                CbcSuites::Sha384,
                ProbeOptions::default(),
                Duration::from_secs(3),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            observation.reaction,
            RecordReaction {
                alerted: true,
                alert_description: Some(20),
                app_data: false,
                closed: true,
            },
            "{record:?}"
        );
        assert!(observation.response_ms < 3000.0, "{observation:?}");
    }
}

#[tokio::test]
async fn silent_open_connection_is_reported_open_after_the_window() {
    let acceptor = legacy_cipher_acceptor(SslVersion::TLS1_1, "ECDHE-ECDSA-AES128-SHA");
    let (addr, _) = spawn_server(acceptor, 1, AfterHandshake::Hold(Duration::from_secs(2)));
    let observation = crafted_record_reaction(
        &localhost_target(addr.port()),
        CraftedRecord::Oracle(MalformedRecordType::ValidPaddingOnly),
        CbcSuites::AnyAesCbc,
        ProbeOptions::default(),
        Duration::from_millis(300),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        observation.reaction,
        RecordReaction {
            alerted: false,
            alert_description: None,
            app_data: false,
            closed: false,
        }
    );
    assert_eq!(observation.response_ms, 300.0);
}

/// A reset after the record (not a read timeout) counts as a close.
#[tokio::test]
async fn reset_after_the_record_is_a_close() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = legacy_cipher_acceptor(SslVersion::TLS1_2, "ECDHE-ECDSA-AES128-SHA");
    std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let mut tls = acceptor.accept(socket).unwrap();
        let mut header = [0u8; 5];
        tls.get_mut().read_exact(&mut header).unwrap();
        socket2::SockRef::from(tls.get_ref())
            .set_linger(Some(Duration::ZERO))
            .unwrap();
    });
    let observation = crafted_record_reaction(
        &localhost_target(addr.port()),
        CraftedRecord::Oracle(MalformedRecordType::BothInvalid),
        CbcSuites::AnyAesCbc,
        ProbeOptions::default(),
        Duration::from_secs(3),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(observation.reaction.closed, "{observation:?}");
    assert!(!observation.reaction.alerted, "{observation:?}");
    assert!(observation.response_ms < 3000.0, "{observation:?}");
}

#[tokio::test]
async fn aead_only_server_has_no_usable_suite() {
    let (addr, _) = spawn_server(tls12_acceptor(false), 1, AfterHandshake::ReadThenClose);
    let reaction = crafted_record_reaction(
        &localhost_target(addr.port()),
        CraftedRecord::ZeroLength {
            valid_padding: true,
        },
        CbcSuites::AnyAesCbc,
        ProbeOptions::default(),
        Duration::from_millis(300),
    )
    .await
    .unwrap();
    assert_eq!(reaction, None);
}

/// A server that closes the connection during the handshake refuses the
/// offered suites (some servers close instead of alerting on no shared
/// cipher), so the probe can fall back to other suites.
#[tokio::test]
async fn clean_close_during_the_handshake_is_a_refusal() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut hello = [0u8; 4096];
        let _ = socket.read(&mut hello);
    });
    let reaction = crafted_record_reaction(
        &localhost_target(addr.port()),
        CraftedRecord::ZeroLength {
            valid_padding: true,
        },
        CbcSuites::Sha384,
        ProbeOptions::default(),
        Duration::from_millis(300),
    )
    .await
    .unwrap();
    assert_eq!(reaction, None);
}

/// A reset during the handshake is a transport failure, not a refusal.
#[tokio::test]
async fn reset_during_the_handshake_is_an_error() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut hello = [0u8; 4096];
        let _ = socket.read(&mut hello);
        socket2::SockRef::from(&socket)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
    });
    let error = crafted_record_reaction(
        &localhost_target(addr.port()),
        CraftedRecord::ZeroLength {
            valid_padding: true,
        },
        CbcSuites::AnyAesCbc,
        ProbeOptions::default(),
        Duration::from_millis(300),
    )
    .await
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("crafted-record probe handshake failed"),
        "{error}"
    );
}

#[tokio::test]
async fn target_without_addresses_is_an_error() {
    let target = Target {
        hostname: "localhost".to_string(),
        port: 443,
        ip_addresses: Vec::new(),
    };
    let error = crafted_record_reaction(
        &target,
        CraftedRecord::ZeroLength {
            valid_padding: true,
        },
        CbcSuites::AnyAesCbc,
        ProbeOptions::default(),
        Duration::from_millis(300),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("No socket addresses"), "{error}");
}

#[test]
fn no_usable_suite_is_logged() {
    let error = openssl::ssl::Error::from(openssl::error::ErrorStack::get());
    let logs = super::super::tests::capture_logs(|| log_no_usable_suite(CbcSuites::Sha384, &error));
    assert!(
        logs.contains("vulnerability.poodle.crafted_record.no_usable_suite"),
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
    let outcome = crafted_record_reaction(
        &crate::vulnerabilities::test_support::sni_capture_target(addr),
        CraftedRecord::Oracle(MalformedRecordType::ValidMacOnly),
        CbcSuites::Sha384,
        options,
        Duration::from_millis(300),
    )
    .await;
    assert_eq!(captured.await.unwrap().as_deref(), Some("vhost.example"));
    // The capture server closes the connection after the ClientHello.
    assert_eq!(outcome.unwrap(), None);
}
