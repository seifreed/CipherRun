use super::*;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// What the fake server does with one received ClientHello.
#[derive(Clone, Copy, Debug)]
enum Reply {
    ServerHello(u16),
    HelloRetry(u16),
    Tls12ServerHello,
    Alert(u8),
    Close,
    Reset,
    Silent,
    Garbage,
}

/// A received ClientHello: handshake message length and record count.
#[derive(Clone, Copy, Debug)]
struct Hello {
    len: usize,
    records: usize,
}

fn server_hello(random: [u8; 32], extensions: &[u8]) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&random);
    body.push(0); // empty session id
    body.extend_from_slice(&[0x13, 0x01, 0x00]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(extensions);
    let mut handshake = vec![0x02];
    handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x03];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

fn tls13_extensions(key_share: &[u8]) -> Vec<u8> {
    let mut ext = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33];
    ext.extend_from_slice(&(key_share.len() as u16).to_be_bytes());
    ext.extend_from_slice(key_share);
    ext
}

fn reply_bytes(reply: Reply) -> Vec<u8> {
    match reply {
        Reply::ServerHello(group) => {
            let mut share = group.to_be_bytes().to_vec();
            share.extend_from_slice(&[0x00, 0x20]);
            share.extend_from_slice(&[7u8; 32]);
            server_hello([1u8; 32], &tls13_extensions(&share))
        }
        Reply::HelloRetry(group) => server_hello(
            HELLO_RETRY_REQUEST_RANDOM,
            &tls13_extensions(&group.to_be_bytes()),
        ),
        // TLS 1.2 ServerHello: renegotiation_info only, no key_share.
        Reply::Tls12ServerHello => server_hello([2u8; 32], &[0xff, 0x01, 0x00, 0x01, 0x00]),
        Reply::Alert(code) => vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, code],
        Reply::Garbage => b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec(),
        Reply::Close | Reply::Reset | Reply::Silent => Vec::new(),
    }
}

async fn read_client_hello(socket: &mut TcpStream) -> Option<Hello> {
    let mut message = Vec::new();
    let mut records = 0;
    loop {
        let mut header = [0u8; 5];
        socket.read_exact(&mut header).await.ok()?;
        let mut body = vec![0u8; usize::from(u16::from_be_bytes([header[3], header[4]]))];
        socket.read_exact(&mut body).await.ok()?;
        records += 1;
        message.extend_from_slice(&body);
        if message.len() >= 4 {
            let len = (usize::from(message[1]) << 16)
                | (usize::from(message[2]) << 8)
                | usize::from(message[3]);
            if message.len() >= 4 + len {
                return Some(Hello { len, records });
            }
        }
    }
}

/// Fake TLS endpoint answering `connections` ClientHellos according to `policy`.
async fn fake_server(
    connections: usize,
    policy: impl Fn(usize, Hello) -> Reply + Send + 'static,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener should bind");
    let addr = listener.local_addr().expect("address should exist");
    tokio::spawn(async move {
        for index in 0..connections {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let Some(hello) = read_client_hello(&mut socket).await else {
                continue;
            };
            match policy(index, hello) {
                Reply::Reset => {
                    socket.set_zero_linger().expect("linger should be set");
                    drop(socket);
                }
                Reply::Silent => {
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        drop(socket);
                    });
                }
                reply => {
                    let _ = socket.write_all(&reply_bytes(reply)).await;
                    let _ = socket.shutdown().await;
                }
            }
        }
    });
    addr
}

fn tester(addr: SocketAddr) -> PqClientHelloTester {
    let target = Target::with_ips("pq.example.test".to_string(), addr.port(), vec![addr.ip()])
        .expect("target should build");
    PqClientHelloTester::new(target)
        .with_sni(None)
        .with_starttls(None, None)
        .with_starttls_server_mode(false)
        .with_timeouts(Duration::from_secs(2), Duration::from_millis(500))
}

fn large(hello: Hello) -> bool {
    hello.len > 1000
}

#[tokio::test]
async fn tolerant_server_accepts_large_and_fragmented_hellos() {
    let addr = fake_server(3, |_, hello| {
        if large(hello) {
            Reply::ServerHello(X25519_MLKEM768)
        } else {
            Reply::ServerHello(X25519)
        }
    })
    .await;

    let result = tester(addr).test().await;

    assert_eq!(result.verdict, ClientHelloToleranceVerdict::Tolerant);
    assert_eq!(result.probes.len(), 3);
    let [baseline, single, fragmented] = &result.probes[..] else {
        panic!("three probes expected");
    };
    assert_eq!(baseline.selected_group.as_deref(), Some("x25519"));
    assert!(baseline.client_hello_bytes < TYPICAL_MSS);
    assert_eq!(single.client_hello_bytes, LARGE_HELLO_TARGET_LEN);
    assert_eq!(single.records, 1);
    assert_eq!(single.selected_group.as_deref(), Some("X25519MLKEM768"));
    assert_eq!(fragmented.records, 2);
    assert_eq!(
        fragmented.client_hello_bytes,
        LARGE_HELLO_TARGET_LEN + TLS_RECORD_HEADER_SIZE
    );
    assert!(result.details.contains("1800-byte"));
}

#[tokio::test]
async fn alert_on_large_hello_is_intolerance() {
    let addr = fake_server(4, |_, hello| {
        if large(hello) {
            Reply::Alert(40)
        } else {
            Reply::ServerHello(X25519)
        }
    })
    .await;

    let result = tester(addr).test().await;

    assert_eq!(result.verdict, ClientHelloToleranceVerdict::Intolerant);
    assert_eq!(result.probes.len(), 4, "baseline is re-checked");
    assert_eq!(result.probes[1].outcome, HelloProbeOutcome::Alert);
    assert_eq!(result.probes[1].alert.as_deref(), Some("handshake_failure"));
    assert!(result.details.contains("alert (handshake_failure)"));
}

#[tokio::test]
async fn dropped_large_hello_is_intolerance() {
    for (reply, outcome) in [
        (Reply::Close, HelloProbeOutcome::ConnectionClosed),
        (Reply::Reset, HelloProbeOutcome::ConnectionReset),
        (Reply::Silent, HelloProbeOutcome::Timeout),
    ] {
        let addr = fake_server(4, move |_, hello| {
            if large(hello) {
                reply
            } else {
                Reply::ServerHello(X25519)
            }
        })
        .await;

        let result = tester(addr).test().await;

        assert_eq!(
            result.verdict,
            ClientHelloToleranceVerdict::Intolerant,
            "{reply:?}"
        );
        assert_eq!(result.probes[1].outcome, outcome, "{reply:?}");
    }
}

#[tokio::test]
async fn rejected_fragmented_hello_is_fragmentation_intolerance() {
    let addr = fake_server(4, |_, hello| {
        if hello.records > 1 {
            Reply::Alert(10)
        } else {
            Reply::HelloRetry(X25519_MLKEM768)
        }
    })
    .await;

    let result = tester(addr).test().await;

    assert_eq!(
        result.verdict,
        ClientHelloToleranceVerdict::FragmentationIntolerant
    );
    assert_eq!(
        result.probes[1].outcome,
        HelloProbeOutcome::HelloRetryRequest
    );
    assert_eq!(
        result.probes[2].alert.as_deref(),
        Some("unexpected_message")
    );
    assert!(result.details.contains("two TLS records"));
}

#[tokio::test]
async fn unstable_baseline_makes_failures_inconclusive() {
    let addr = fake_server(4, |index, _| {
        if index == 0 {
            Reply::Tls12ServerHello
        } else {
            Reply::Garbage
        }
    })
    .await;

    let result = tester(addr).test().await;

    assert_eq!(result.verdict, ClientHelloToleranceVerdict::Inconclusive);
    assert_eq!(
        result.probes[0].selected_group, None,
        "TLS 1.2 has no key_share"
    );
    assert_eq!(
        result.probes[1].outcome,
        HelloProbeOutcome::UnexpectedResponse
    );
    assert_eq!(result.probes.len(), 4);
}

#[tokio::test]
async fn failed_baseline_skips_large_probes() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener should bind");
    let addr = listener.local_addr().expect("address should exist");
    drop(listener);

    let result = tester(addr).test().await;

    assert_eq!(result.verdict, ClientHelloToleranceVerdict::Inconclusive);
    assert_eq!(result.probes.len(), 1);
    assert_eq!(result.probes[0].outcome, HelloProbeOutcome::NotSent);
    assert!(
        result
            .details
            .contains("Baseline classical ClientHello failed")
    );
}

#[tokio::test]
async fn missing_address_is_not_sent() {
    let tester = PqClientHelloTester::new(Target {
        hostname: "pq.example.test".to_string(),
        port: 443,
        ip_addresses: Vec::new(),
    });

    let probe = tester.probe(HelloProbeKind::LargeSingleRecord).await;

    assert_eq!(probe.outcome, HelloProbeOutcome::NotSent);
    assert_eq!(probe.detail.as_deref(), Some("no resolved address"));
}

#[tokio::test]
async fn unbuildable_hello_is_not_sent() {
    // An SNI name longer than a TLS vector can carry cannot be encoded.
    let tester = PqClientHelloTester::new(Target {
        hostname: "pq.example.test".to_string(),
        port: 443,
        ip_addresses: Vec::new(),
    })
    .with_sni(Some("a".repeat(70_000)));

    let probe = tester.probe(HelloProbeKind::Baseline).await;

    assert_eq!(probe.outcome, HelloProbeOutcome::NotSent);
    assert!(probe.detail.is_some());
}

#[tokio::test]
async fn real_openssl_server_selects_the_hybrid_group() {
    use openssl::ssl::{SslAcceptor, SslMethod, SslVersion};

    let key = openssl::pkey::PKey::generate_ed25519().expect("key should generate");
    let mut name = openssl::x509::X509NameBuilder::new().expect("name should build");
    name.append_entry_by_text("CN", "pq.example.test")
        .expect("CN should be set");
    let name = name.build();
    let mut cert = openssl::x509::X509::builder().expect("certificate should build");
    cert.set_subject_name(&name).expect("subject should be set");
    cert.set_issuer_name(&name).expect("issuer should be set");
    cert.set_pubkey(&key).expect("key should be set");
    cert.set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&openssl::asn1::Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    cert.sign(&key, openssl::hash::MessageDigest::null())
        .expect("certificate should be signed");
    let mut acceptor = SslAcceptor::mozilla_modern_v5(SslMethod::tls()).expect("acceptor");
    acceptor.set_private_key(&key).unwrap();
    acceptor.set_certificate(&cert.build()).unwrap();
    acceptor
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    if acceptor.set_groups_list("X25519MLKEM768:X25519").is_err() {
        // The linked OpenSSL predates ML-KEM; the fake-server tests cover the rest.
        return;
    }
    let acceptor = acceptor.build();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
    let addr = listener.local_addr().expect("address should exist");
    std::thread::spawn(move || {
        for stream in listener.incoming().take(3).flatten() {
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            // The probe never finishes the handshake.
            let _ = acceptor.accept(stream);
        }
    });

    let result = tester(addr).test().await;

    assert_eq!(result.verdict, ClientHelloToleranceVerdict::Tolerant);
    assert_eq!(
        result.probes[1].selected_group.as_deref(),
        Some("X25519MLKEM768"),
        "a well-formed ML-KEM-768 share must pass OpenSSL's encapsulation-key check"
    );
    assert_eq!(
        result.probes[2].selected_group.as_deref(),
        Some("X25519MLKEM768")
    );
}

#[tokio::test]
async fn write_failure_is_reported_as_reset() {
    let (mut client, server) = tokio::io::duplex(16);
    drop(server);

    let (reply, end) = exchange(&mut client, &[0u8; 64], Duration::from_millis(100)).await;

    assert!(reply.is_empty());
    assert_eq!(end, ReadEnd::Reset);
}

#[test]
fn ip_target_omits_sni_and_long_names_skip_padding() {
    let ip_target = PqClientHelloTester::new(Target {
        hostname: "192.0.2.1".to_string(),
        port: 443,
        ip_addresses: Vec::new(),
    });
    let with_ip = ip_target
        .records(HelloProbeKind::Baseline)
        .expect("baseline should build");
    let named = PqClientHelloTester::new(Target {
        hostname: "192.0.2.1".to_string(),
        port: 443,
        ip_addresses: Vec::new(),
    })
    .with_sni(Some("pq.example.test".to_string()))
    .records(HelloProbeKind::Baseline)
    .expect("baseline should build");
    assert_eq!(named.len(), with_ip.len() + 4 + 5 + "pq.example.test".len());

    let long = PqClientHelloTester::new(Target {
        hostname: "192.0.2.1".to_string(),
        port: 443,
        ip_addresses: Vec::new(),
    })
    .with_sni(Some("a".repeat(400)))
    .records(HelloProbeKind::LargeSingleRecord)
    .expect("large hello should build");
    assert!(long.len() > LARGE_HELLO_TARGET_LEN, "no padding is added");
}

#[test]
fn fragmenting_keeps_the_handshake_message_intact() {
    let record = [0x16, 0x03, 0x01, 0x00, 0x05, 1, 2, 3, 4, 5];

    let wire = fragment_handshake_record(&record);

    assert_eq!(
        wire,
        [
            0x16, 0x03, 0x01, 0x00, 0x02, 1, 2, 0x16, 0x03, 0x01, 0x00, 0x03, 3, 4, 5
        ]
    );
}

#[test]
fn key_share_parser_tolerates_truncated_and_foreign_records() {
    let full = reply_bytes(Reply::ServerHello(0x11eb));
    assert_eq!(selected_key_share_group(&full), Some(0x11eb));
    assert_eq!(selected_key_share_group(&full[..40]), None);
    assert_eq!(selected_key_share_group(&full[..full.len() - 36]), None);
    assert_eq!(
        selected_key_share_group(&reply_bytes(Reply::Tls12ServerHello)),
        None
    );

    let unknown = classify_reply(
        HelloProbeKind::Baseline,
        &reply_bytes(Reply::HelloRetry(0x7777)),
        ReadEnd::Complete,
    );
    assert_eq!(unknown.selected_group.as_deref(), Some("0x7777"));
}

#[test]
fn classification_covers_partial_and_empty_replies() {
    let alert_without_code =
        classify_reply(HelloProbeKind::Baseline, &[0x15, 0x03], ReadEnd::Closed);
    assert_eq!(alert_without_code.outcome, HelloProbeOutcome::Alert);
    assert_eq!(alert_without_code.alert, None);
    for (end, outcome) in [
        (ReadEnd::Timeout, HelloProbeOutcome::Timeout),
        (ReadEnd::Reset, HelloProbeOutcome::ConnectionReset),
        (ReadEnd::Closed, HelloProbeOutcome::ConnectionClosed),
        (ReadEnd::Complete, HelloProbeOutcome::ConnectionClosed),
    ] {
        assert_eq!(
            classify_reply(HelloProbeKind::Baseline, &[], end).outcome,
            outcome
        );
    }
    assert_eq!(record_total_len(&[0x16, 0x03]), None);
    assert_eq!(
        record_total_len(&[0x16, 0x03, 0x03, 0xff, 0xff, 0]),
        Some(6)
    );
}

#[test]
fn labels_and_serialization_are_stable() {
    for (outcome, label) in [
        (HelloProbeOutcome::ServerHello, "ServerHello"),
        (HelloProbeOutcome::HelloRetryRequest, "HelloRetryRequest"),
        (HelloProbeOutcome::Alert, "alert"),
        (HelloProbeOutcome::Timeout, "no response (timeout)"),
        (HelloProbeOutcome::ConnectionReset, "connection reset"),
        (
            HelloProbeOutcome::ConnectionClosed,
            "connection closed without reply",
        ),
        (HelloProbeOutcome::UnexpectedResponse, "unexpected response"),
        (HelloProbeOutcome::NotSent, "not sent"),
    ] {
        assert_eq!(outcome.label(), label);
    }
    for (kind, label) in [
        (HelloProbeKind::Baseline, "baseline (classical, one record)"),
        (
            HelloProbeKind::LargeSingleRecord,
            "large PQ hello (one record)",
        ),
        (
            HelloProbeKind::LargeFragmented,
            "large PQ hello (two records)",
        ),
    ] {
        assert_eq!(kind.label(), label);
    }
    for (verdict, label) in [
        (ClientHelloToleranceVerdict::Tolerant, "tolerant"),
        (ClientHelloToleranceVerdict::Intolerant, "intolerant"),
        (
            ClientHelloToleranceVerdict::FragmentationIntolerant,
            "fragmentation intolerant",
        ),
        (ClientHelloToleranceVerdict::Inconclusive, "inconclusive"),
    ] {
        assert_eq!(verdict.label(), label);
    }
    assert_eq!(
        serde_json::to_value(ClientHelloToleranceVerdict::FragmentationIntolerant).unwrap(),
        "fragmentation_intolerant"
    );
    assert_eq!(
        serde_json::to_value(HelloProbeKind::LargeSingleRecord).unwrap(),
        "large_single_record"
    );
}

#[test]
fn completion_event_is_logged_with_the_verdict() {
    #[derive(Clone)]
    struct LogWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for LogWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let writer_logs = std::sync::Arc::clone(&logs);
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || LogWriter(std::sync::Arc::clone(&writer_logs)))
        .finish();
    let _guard = crate::test_tracing::set_subscriber(subscriber);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let tester = PqClientHelloTester::new(Target {
            hostname: "pq.example.test".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        });
        tester.test().await
    });

    let output = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
    assert!(output.contains(EVENT_DONE), "{output}");
    assert!(output.contains("\"verdict\":\"inconclusive\""), "{output}");
    assert!(output.contains(EVENT_PROBE), "{output}");
}

#[test]
fn mlkem768_share_is_a_well_formed_encapsulation_key() {
    use crate::protocols::groups::MLKEM768_ENCAPSULATION_KEY_LEN;
    let key = mlkem768_encapsulation_key();
    assert_eq!(key.len(), MLKEM768_ENCAPSULATION_KEY_LEN);
    for chunk in key[..1152].chunks(3) {
        let a = u16::from(chunk[0]) | (u16::from(chunk[1] & 0x0f) << 8);
        let b = u16::from(chunk[1] >> 4) | (u16::from(chunk[2]) << 4);
        assert!(a < 3329 && b < 3329, "coefficients must be reduced mod q");
    }
}
