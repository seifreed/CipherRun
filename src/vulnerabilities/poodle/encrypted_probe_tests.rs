use super::*;
use crate::vulnerabilities::poodle::MalformedRecordType;
use crate::vulnerabilities::poodle::cbc_suites::{CBC_SUITES, CipherKind, Mac};
use crate::vulnerabilities::poodle::network_probes::ProbeBackend;
use crate::vulnerabilities::poodle::record_layer::cbc;
use crate::vulnerabilities::poodle::test_servers::{AfterHandshake, RsaServer, spawn_server};
use crate::vulnerabilities::test_support::{
    legacy_cipher_acceptor, localhost_target, tls12_acceptor,
};
use openssl::ssl::SslVersion;
use openssl::symm::Mode;
use std::net::TcpListener;

fn family(protocol: CbcProtocol, cipher: CipherKind, mac: Mac) -> CbcFamily {
    CbcFamily {
        protocol,
        cipher,
        mac,
    }
}

const TLS12_AES_SHA384: CbcFamily = CbcFamily {
    protocol: CbcProtocol::Tls12,
    cipher: CipherKind::Aes,
    mac: Mac::Sha384,
};
const TLS10_AES_SHA: CbcFamily = CbcFamily {
    protocol: CbcProtocol::Tls10,
    cipher: CipherKind::Aes,
    mac: Mac::Sha1,
};

const BAD_RECORD_MAC_CLOSE: RecordReaction = RecordReaction {
    alerted: true,
    alert_description: Some(20),
    app_data: false,
    closed: true,
};

/// A patched server (OpenSSL 3) rejects every crafted record with an
/// encrypted bad_record_mac alert and closes the connection, over TLS 1.2
/// and over TLS 1.0, whose alert decrypts only with the chained IV.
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
    for (acceptor, family) in [
        (
            legacy_cipher_acceptor(SslVersion::TLS1_2, "ECDHE-ECDSA-AES256-SHA384"),
            TLS12_AES_SHA384,
        ),
        (
            RsaServer::new(SslVersion::TLS1, "AES128-SHA").acceptor(),
            TLS10_AES_SHA,
        ),
    ] {
        let (addr, _) = spawn_server(acceptor, records.len(), AfterHandshake::ReadThenClose);
        let target = localhost_target(addr.port());
        for record in records {
            let observation = super::super::network_probes::NetworkProbeBackend
                .crafted_record_reaction(
                    &target,
                    record,
                    family,
                    ProbeOptions::default(),
                    Duration::from_secs(3),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                observation.reaction, BAD_RECORD_MAC_CLOSE,
                "{record:?} {family}"
            );
            assert!(observation.response_ms < 3000.0, "{observation:?}");
        }
    }
}

#[tokio::test]
async fn silent_open_connection_is_reported_open_after_the_window() {
    let acceptor = legacy_cipher_acceptor(SslVersion::TLS1_1, "ECDHE-ECDSA-AES128-SHA");
    let (addr, _) = spawn_server(acceptor, 1, AfterHandshake::Hold(Duration::from_secs(2)));
    let observation = crafted_record_reaction(
        &localhost_target(addr.port()),
        CraftedRecord::Oracle(MalformedRecordType::ValidPaddingOnly),
        family(CbcProtocol::Tls11, CipherKind::Aes, Mac::Sha1),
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
        family(CbcProtocol::Tls12, CipherKind::Aes, Mac::Sha1),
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

#[test]
fn aead_only_server_has_no_usable_suite_and_it_is_logged() {
    let (addr, _) = spawn_server(tls12_acceptor(false), 1, AfterHandshake::ReadThenClose);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut reaction = None;
    let logs = super::super::tests::capture_logs(|| {
        reaction = Some(runtime.block_on(crafted_record_reaction(
            &localhost_target(addr.port()),
            CraftedRecord::ZeroLength {
                valid_padding: true,
            },
            family(CbcProtocol::Tls12, CipherKind::Aes, Mac::Sha1),
            ProbeOptions::default(),
            Duration::from_millis(300),
        )));
    });
    assert_eq!(reaction.unwrap().unwrap(), None);
    assert!(
        logs.contains("vulnerability.poodle.crafted_record.no_usable_suite"),
        "{logs}"
    );
    assert!(logs.contains("TLS 1.2 AES-CBC/SHA-1"), "{logs}");
}

/// A server that closes the connection during the handshake refuses the
/// offered suites (some servers close instead of alerting on no shared
/// cipher).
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
        TLS12_AES_SHA384,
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
    let outcome = crafted_record_reaction(
        &localhost_target(addr.port()),
        CraftedRecord::ZeroLength {
            valid_padding: true,
        },
        TLS10_AES_SHA,
        ProbeOptions::default(),
        Duration::from_millis(300),
    )
    .await;
    assert!(outcome.is_err(), "{outcome:?}");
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
        TLS10_AES_SHA,
        ProbeOptions::default(),
        Duration::from_millis(300),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("No socket addresses"), "{error}");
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
        TLS12_AES_SHA384,
        options,
        Duration::from_millis(300),
    )
    .await;
    assert_eq!(captured.await.unwrap().as_deref(), Some("vhost.example"));
    // The capture server closes the connection after the ClientHello.
    assert_eq!(outcome.unwrap(), None);
}

/// Discovery: the server's pick over a protocol, then its next pick once
/// that family is excluded, until it refuses.
#[tokio::test]
async fn accepted_family_follows_the_server_choice() {
    let acceptor = RsaServer::new(SslVersion::TLS1_2, "AES128-SHA256:AES256-SHA").acceptor();
    let (addr, _) = spawn_server(acceptor, 3, AfterHandshake::ReadThenClose);
    let target = localhost_target(addr.port());
    let options = ProbeOptions::default();
    let sha256 = family(CbcProtocol::Tls12, CipherKind::Aes, Mac::Sha256);
    let sha1 = family(CbcProtocol::Tls12, CipherKind::Aes, Mac::Sha1);
    let first = accepted_family(&target, CbcProtocol::Tls12, &[], options).await;
    assert_eq!(first.unwrap(), Some(sha256));
    let second = accepted_family(&target, CbcProtocol::Tls12, &[sha256], options).await;
    assert_eq!(second.unwrap(), Some(sha1));
    let none = accepted_family(&target, CbcProtocol::Tls12, &[sha256, sha1], options).await;
    assert_eq!(none.unwrap(), None);
}

/// With every family excluded there is nothing to offer: no connection.
#[tokio::test]
async fn accepted_family_without_suites_to_offer_does_not_connect() {
    let excluded: Vec<CbcFamily> = CBC_SUITES
        .iter()
        .map(|suite| CbcFamily::of(CbcProtocol::Tls10, suite))
        .collect();
    let unreachable = localhost_target(1);
    let outcome = accepted_family(
        &unreachable,
        CbcProtocol::Tls10,
        &excluded,
        ProbeOptions::default(),
    )
    .await;
    assert_eq!(outcome.unwrap(), None);
}

fn record_bytes(records: &[(u8, &[u8])]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (content_type, fragment) in records {
        bytes.extend([*content_type, 3, 1]);
        bytes.extend((fragment.len() as u16).to_be_bytes());
        bytes.extend(*fragment);
    }
    bytes
}

/// TLS 1.0: application data before the alert advances the server's CBC
/// chain, so the alert still decrypts; later alerts and truncated records
/// do not change the reaction.
#[test]
fn records_are_classified_along_the_tls10_chain() {
    let suite = CBC_SUITES
        .iter()
        .find(|suite| suite.name == "TLS_RSA_WITH_3DES_EDE_CBC_SHA")
        .unwrap();
    let mut keys = SessionKeys::derive(CbcProtocol::Tls10, suite, &[1; 48], &[2; 64]).unwrap();
    let data = cbc(
        suite.cipher,
        Mode::Encrypt,
        &keys.server_key,
        &keys.server_iv,
        &[0x41; 32],
    )
    .unwrap();
    let mut alert = vec![2, 20];
    alert.extend([0; 22]);
    let alert = cbc(
        suite.cipher,
        Mode::Encrypt,
        &keys.server_key,
        &data[24..],
        &alert,
    )
    .unwrap();
    let mut stream = record_bytes(&[
        (CONTENT_TYPE_APPLICATION_DATA, &data),
        (CONTENT_TYPE_ALERT, &alert),
        (CONTENT_TYPE_ALERT, &[2, 40]),
    ]);
    // A truncated trailing record.
    stream.extend([CONTENT_TYPE_ALERT, 3, 1, 0, 40, 1]);
    assert_eq!(
        classify_records(&stream, &mut keys).unwrap(),
        RecordReaction {
            alerted: true,
            alert_description: Some(20),
            app_data: true,
            closed: false,
        }
    );
    let truncated = [CONTENT_TYPE_ALERT, 3, 1, 0, 40, 1];
    let reaction = classify_records(&truncated, &mut keys).unwrap();
    assert!(reaction.alerted && reaction.alert_description.is_none());
    assert_eq!(
        classify_records(&[0x16, 3, 1, 0, 1, 0], &mut keys).unwrap(),
        RecordReaction {
            alerted: false,
            alert_description: None,
            app_data: false,
            closed: false,
        }
    );
}

/// An IP-literal target gets no SNI, and its application request names the
/// address itself.
#[tokio::test]
async fn ip_literal_target_sends_no_sni_and_names_the_address() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let target = Target::with_ips("127.0.0.1".to_string(), addr.port(), vec![addr.ip()]).unwrap();
    let (_stream, host, sni) = connect(&target, ProbeOptions::default()).await.unwrap();
    assert_eq!(host, "127.0.0.1");
    assert_eq!(sni, None);
}

/// With no observation window left the read loop stops before reading: the
/// connection is reported open and silent, reacting after the (empty) window.
#[test]
fn exhausted_window_observes_an_open_silent_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut stream = StdTcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let suite = CBC_SUITES
        .iter()
        .find(|suite| suite.name == "TLS_RSA_WITH_AES_128_CBC_SHA")
        .unwrap();
    let mut keys = SessionKeys::derive(CbcProtocol::Tls12, suite, &[1; 48], &[2; 64]).unwrap();
    let observation = observe_reaction(&mut stream, Duration::ZERO, &mut keys).unwrap();
    assert_eq!(
        observation,
        RecordObservation {
            reaction: RecordReaction {
                alerted: false,
                alert_description: None,
                app_data: false,
                closed: false,
            },
            response_ms: 0.0,
        }
    );
}

/// Regression: a server that resets the connection in answer to the probe
/// record made macOS refuse the read timeout with EINVAL, so the
/// observation failed with a local error instead of reporting the close.
#[test]
fn a_reset_before_the_read_is_observed_as_a_close() {
    let mut stream = crate::utils::test_support::connection_reset_after(b"");
    let suite = CBC_SUITES
        .iter()
        .find(|suite| suite.name == "TLS_RSA_WITH_AES_128_CBC_SHA")
        .unwrap();
    let mut keys = SessionKeys::derive(CbcProtocol::Tls12, suite, &[1; 48], &[2; 64]).unwrap();
    let observation = observe_reaction(&mut stream, Duration::from_secs(2), &mut keys)
        .expect("a reset is the server's reaction, not a probe failure");
    assert!(observation.reaction.closed);
    assert!(!observation.reaction.alerted);
}

/// Discovery behind a connection limiter: a hello reset by the limiter is
/// sent again after the pacer's pause and the family is found; a reset the
/// server sends itself refuses the suites; one a throttling backend still
/// sends after the runs fails the discovery probe.
#[tokio::test]
async fn accepted_family_sends_a_throttled_reset_hello_again() {
    use crate::utils::backend_pacer::ResetVerdict;
    use crate::utils::test_support::{fast_backend_pacer, spawn_reset_limiter};
    let acceptor = RsaServer::new(SslVersion::TLS1_2, "AES128-SHA256").acceptor();
    let (upstream, _) = spawn_server(acceptor, 2, AfterHandshake::ReadThenClose);
    let (limiter, resets) = spawn_reset_limiter(upstream, 1, Duration::from_millis(15)).await;
    let pacer = fast_backend_pacer(limiter);
    // A connection of another phase takes the limiter's burst.
    drop(std::net::TcpStream::connect(limiter).unwrap());
    let target = localhost_target(limiter.port());
    let options = ProbeOptions::default();
    let found = accepted_family(&target, CbcProtocol::Tls12, &[], options).await;
    assert_eq!(
        found.unwrap(),
        Some(family(CbcProtocol::Tls12, CipherKind::Aes, Mac::Sha256))
    );
    assert_eq!(resets.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(pacer.verdict(), ResetVerdict::Throttling);

    let (limiter, _) =
        spawn_reset_limiter(([127, 0, 0, 1], 9).into(), 0, Duration::from_secs(60)).await;
    let pacer = fast_backend_pacer(limiter);
    let target = localhost_target(limiter.port());
    let refused = accepted_family(&target, CbcProtocol::Tls12, &[], options).await;
    assert_eq!(refused.unwrap(), None);
    assert_eq!(pacer.verdict(), ResetVerdict::Deterministic);
    pacer.set_verdict(ResetVerdict::Throttling);
    let error = accepted_family(&target, CbcProtocol::Tls12, &[], options)
        .await
        .unwrap_err();
    assert!(
        crate::utils::backend_pacer::is_connection_reset(&error),
        "{error}"
    );
}
