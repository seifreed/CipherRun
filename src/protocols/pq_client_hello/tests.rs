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

/// Regression: a connection limiter's reset of the large hello read as
/// intolerance, since the fragmented hello and the baseline sent after it
/// got through. The pacer now pauses after the reset and sends the hello
/// again, and its answer shows the server is tolerant.
#[tokio::test]
async fn limiter_reset_of_the_large_hello_is_sent_again() {
    let addr = fake_server(5, |index, hello| match index {
        1 => Reply::Reset,
        _ if large(hello) => Reply::ServerHello(X25519_MLKEM768),
        _ => Reply::ServerHello(X25519),
    })
    .await;
    let pacer = crate::utils::test_support::fast_backend_pacer(addr);

    let result = tester(addr).test().await;

    assert_eq!(result.verdict, ClientHelloToleranceVerdict::Tolerant);
    assert_eq!(result.probes[1].outcome, HelloProbeOutcome::ServerHello);
    assert_eq!(
        pacer.verdict(),
        crate::utils::backend_pacer::ResetVerdict::Throttling
    );
}

/// A server that resets every large hello resets it itself: after one
/// cooldown the reset is its answer, and intolerance.
#[tokio::test]
async fn server_resetting_every_large_hello_is_intolerant() {
    let addr = fake_server(6, |_, hello| {
        if large(hello) {
            Reply::Reset
        } else {
            Reply::ServerHello(X25519)
        }
    })
    .await;
    let pacer = crate::utils::test_support::fast_backend_pacer(addr);

    let result = tester(addr).test().await;

    assert_eq!(result.verdict, ClientHelloToleranceVerdict::Intolerant);
    assert_eq!(result.probes[1].outcome, HelloProbeOutcome::ConnectionReset);
    assert_eq!(
        pacer.verdict(),
        crate::utils::backend_pacer::ResetVerdict::Deterministic
    );
}

/// On a backend that throttles this client, a large hello still reset
/// after its runs cannot be told from the limiter: inconclusive.
#[tokio::test]
async fn large_hello_reset_on_a_throttling_backend_is_inconclusive() {
    let addr = fake_server(8, |index, hello| match index {
        0 | 2..=4 => Reply::Reset,
        _ if large(hello) => Reply::ServerHello(X25519_MLKEM768),
        _ => Reply::ServerHello(X25519),
    })
    .await;
    let _pacer = crate::utils::test_support::fast_backend_pacer(addr);

    let result = tester(addr).test().await;

    assert_eq!(result.verdict, ClientHelloToleranceVerdict::Inconclusive);
    assert_eq!(result.probes[1].outcome, HelloProbeOutcome::ConnectionReset);
    assert!(result.details.contains("throttles"), "{}", result.details);
}

/// A close, a timeout or a hello that could not be sent is no answer for
/// the pacer; every reply that parses is one.
#[test]
fn hello_runs_tell_resets_from_answers_and_failures() {
    use crate::utils::backend_pacer::ProbeRun;
    for (outcome, run) in [
        (HelloProbeOutcome::ConnectionReset, ProbeRun::Reset),
        (HelloProbeOutcome::ServerHello, ProbeRun::Answered),
        (HelloProbeOutcome::HelloRetryRequest, ProbeRun::Answered),
        (HelloProbeOutcome::Alert, ProbeRun::Answered),
        (HelloProbeOutcome::UnexpectedResponse, ProbeRun::Answered),
        (HelloProbeOutcome::Timeout, ProbeRun::Failed),
        (HelloProbeOutcome::ConnectionClosed, ProbeRun::Failed),
        (HelloProbeOutcome::NotSent, ProbeRun::Failed),
    ] {
        assert_eq!(hello_run(outcome), run, "{outcome:?}");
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

/// TLS 1.3 OpenSSL server holding an Ed25519 certificate, accepting only
/// `groups`, answering `connections` handshakes; `None` when the linked
/// OpenSSL predates ML-KEM.
pub(crate) fn openssl_tls13_server(groups: &str, connections: usize) -> Option<SocketAddr> {
    openssl_server_from(groups, connections, openssl::ssl::SslVersion::TLS1_3)
}

/// Like [`openssl_tls13_server`], accepting protocol versions from
/// `min_version` up. With TLS 1.2 allowed and only an ML-KEM group, a TLS 1.2
/// hello fails with `handshake_failure` (no shared group), not
/// `protocol_version`.
pub(crate) fn openssl_server_from(
    groups: &str,
    connections: usize,
    min_version: openssl::ssl::SslVersion,
) -> Option<SocketAddr> {
    use openssl::ssl::{SslAcceptor, SslMethod};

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
    acceptor.set_min_proto_version(Some(min_version)).unwrap();
    acceptor.set_groups_list(groups).ok()?;
    let acceptor = acceptor.build();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
    let addr = listener.local_addr().expect("address should exist");
    std::thread::spawn(move || {
        for stream in listener.incoming().take(connections).flatten() {
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            // The probe never finishes the handshake.
            drop(acceptor.accept(stream));
        }
    });
    Some(addr)
}

/// Regression: an X25519MLKEM768-only server refused the baseline (x25519
/// only) with handshake_failure, so the verdict was inconclusive although
/// the large post-quantum hellos are what every client of it sends.
#[tokio::test]
async fn hybrid_only_server_answers_the_baseline_with_a_hello_retry() {
    let Some(addr) = openssl_tls13_server("X25519MLKEM768", 3) else {
        return;
    };

    let result = tester(addr).test().await;

    assert_eq!(result.verdict, ClientHelloToleranceVerdict::Tolerant);
    assert_eq!(
        result.probes[0].outcome,
        HelloProbeOutcome::HelloRetryRequest
    );
    assert_eq!(
        result.probes[0].selected_group.as_deref(),
        Some("X25519MLKEM768")
    );
    assert!(result.probes[0].client_hello_bytes < TYPICAL_MSS);
}

/// Regression: a server accepting only pure ML-KEM-768 (`openssl s_server
/// -groups MLKEM768`) refused the baseline, which listed the hybrids only,
/// so the verdict was inconclusive; every probe now lists pure ML-KEM too.
#[tokio::test]
async fn pure_ml_kem_server_answers_every_probe_with_a_hello_retry() {
    let Some(addr) = openssl_tls13_server("MLKEM768", 4) else {
        return;
    };

    let result = tester(addr).test().await;

    assert_eq!(result.verdict, ClientHelloToleranceVerdict::Tolerant);
    for probe in &result.probes {
        assert_eq!(probe.outcome, HelloProbeOutcome::HelloRetryRequest);
        assert_eq!(probe.selected_group.as_deref(), Some("MLKEM768"));
    }
}

#[tokio::test]
async fn real_openssl_server_selects_the_hybrid_group() {
    let Some(addr) = openssl_tls13_server("X25519MLKEM768:X25519", 3) else {
        // The linked OpenSSL predates ML-KEM; the fake-server tests cover the rest.
        return;
    };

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

    let (reply, end, _) = exchange(&mut client, &[0u8; 64], Duration::from_millis(100)).await;

    assert!(reply.is_empty());
    assert_eq!(end, ReadEnd::Reset);
}

#[tokio::test]
async fn warning_alert_before_the_server_hello_is_skipped() {
    // Regression: a warning unrecognized_name alert ahead of a TLS 1.2
    // ServerHello (Apache without a matching ServerName) was classified as
    // the server's alert, so a TLS 1.2 server's baseline read as refused.
    let (mut client, mut server) = tokio::io::duplex(4096);
    let server_hello = [22, 3, 3, 0, 3, 2, 0, 0];
    server.write_all(&[21, 3, 3, 0, 2, 1, 112]).await.unwrap();
    server.write_all(&server_hello).await.unwrap();

    let (reply, end, _) = exchange(&mut client, &[0u8; 64], Duration::from_millis(100)).await;

    assert_eq!(reply, server_hello);
    assert_eq!(end, ReadEnd::Complete);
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
    use crate::protocols::groups::mlkem_encapsulation_key;
    let key = mlkem_encapsulation_key(3);
    // k=3 polynomials of 256 12-bit coefficients plus the 32-byte seed rho.
    assert_eq!(key.len(), 1184);
    for chunk in key[..1152].chunks(3) {
        let a = u16::from(chunk[0]) | (u16::from(chunk[1] & 0x0f) << 8);
        let b = u16::from(chunk[1] >> 4) | (u16::from(chunk[2]) << 4);
        assert!(a < 3329 && b < 3329, "coefficients must be reduced mod q");
    }
}

fn at(address: &str, verdict: ClientHelloToleranceVerdict) -> PqClientHelloToleranceResult {
    PqClientHelloToleranceResult {
        verdict,
        probes: Vec::new(),
        details: format!("{} details", verdict.label()),
        address: Some(address.to_string()),
        addresses: Vec::new(),
    }
}

#[test]
fn merge_of_nothing_or_one_address_is_unchanged() {
    use ClientHelloToleranceVerdict as V;
    assert!(PqClientHelloToleranceResult::merge([]).is_none());
    let one = at("192.0.2.1:443", V::Intolerant);
    assert_eq!(
        PqClientHelloToleranceResult::merge([&one]),
        Some(one.clone())
    );
    // The same address reported twice is one address.
    assert_eq!(PqClientHelloToleranceResult::merge([&one, &one]), Some(one));
}

#[test]
fn merge_reports_the_most_severe_clean_verdict_and_names_the_addresses() {
    use ClientHelloToleranceVerdict as V;
    let cases = [
        (
            vec![V::Tolerant, V::Intolerant, V::Inconclusive],
            V::Intolerant,
        ),
        (
            vec![V::FragmentationIntolerant, V::Tolerant],
            V::FragmentationIntolerant,
        ),
        // An inconclusive address does not hide a clean answer from another.
        (vec![V::Inconclusive, V::Tolerant], V::Tolerant),
        (vec![V::Inconclusive, V::Inconclusive], V::Inconclusive),
    ];
    for (verdicts, expected) in cases {
        let results: Vec<_> = verdicts
            .iter()
            .enumerate()
            .map(|(index, verdict)| at(&format!("192.0.2.{}:443", index + 1), *verdict))
            .collect();

        let merged = PqClientHelloToleranceResult::merge(&results).expect("merged");

        assert_eq!(merged.verdict, expected, "{verdicts:?}");
        assert_eq!(merged.addresses.len(), verdicts.len());
        assert!(merged.probes.is_empty() && merged.address.is_none());
        let representative = results.iter().find(|r| r.verdict == expected).unwrap();
        assert!(
            merged.details.ends_with(&format!(
                "{}: {}",
                representative.address_label(),
                representative.details
            )),
            "{}",
            merged.details
        );
    }
    let merged = PqClientHelloToleranceResult::merge(&[
        at("192.0.2.2:443", V::Tolerant),
        at("192.0.2.1:443", V::Intolerant),
        at("192.0.2.3:443", V::Inconclusive),
    ])
    .unwrap();
    assert!(merged.details.starts_with(
        "3 addresses probed (intolerant 192.0.2.1:443; tolerant 192.0.2.2:443; inconclusive 192.0.2.3:443). 192.0.2.1:443: intolerant details"
    ));
}

#[test]
fn merge_is_sorted_by_address_flattened_and_keeps_the_worst_duplicate() {
    use ClientHelloToleranceVerdict as V;
    let first = PqClientHelloToleranceResult::merge(&[
        at("10.0.0.2:443", V::Tolerant),
        at("[2001:db8::1]:443", V::Tolerant),
    ])
    .unwrap();
    let mut unresolved = at("", V::Inconclusive);
    unresolved.address = None;
    // A second MX host shares 10.0.0.2 and is intolerant there.
    let second = PqClientHelloToleranceResult::merge(&[
        at("9.0.0.1:443", V::Tolerant),
        at("10.0.0.2:443", V::Intolerant),
        at("not-an-address", V::Tolerant),
        unresolved,
    ])
    .unwrap();

    let merged = PqClientHelloToleranceResult::merge([&second, &first]).unwrap();

    let order: Vec<_> = merged
        .addresses
        .iter()
        .map(|entry| (entry.address_label(), entry.verdict))
        .collect();
    assert_eq!(
        order,
        [
            ("unresolved address", V::Inconclusive),
            ("not-an-address", V::Tolerant),
            ("9.0.0.1:443", V::Tolerant),
            ("10.0.0.2:443", V::Intolerant),
            ("[2001:db8::1]:443", V::Tolerant),
        ]
    );
    assert_eq!(merged.verdict, V::Intolerant);
    assert_eq!(
        PqClientHelloToleranceResult::merge([&first, &second]),
        Some(merged),
        "input order does not matter"
    );
}

#[test]
fn first_failure_names_the_failed_probe() {
    let mut result = at("192.0.2.1:443", ClientHelloToleranceVerdict::Tolerant);
    assert!(result.first_failure().is_none());
    result.probes = vec![
        HelloProbeResult::bare(HelloProbeKind::Baseline, HelloProbeOutcome::ServerHello),
        HelloProbeResult::bare(HelloProbeKind::LargeFragmented, HelloProbeOutcome::Timeout),
    ];
    assert_eq!(
        result.first_failure().as_deref(),
        Some("large PQ hello (two records): no response (timeout)")
    );
}

/// A tolerant server and one that drops large hellos, as two addresses of a
/// load balancer: each per-address scan probes its own address and the
/// multi-IP aggregation reports the fleet intolerant, naming the bad address,
/// with the score penalty applied once.
#[tokio::test]
async fn two_backends_one_dropping_large_hellos_make_the_fleet_intolerant() {
    let tolerant = fake_server(3, |_, _| Reply::ServerHello(X25519)).await;
    let dropping = fake_server(4, |_, hello| {
        if large(hello) {
            Reply::Reset
        } else {
            Reply::ServerHello(X25519)
        }
    })
    .await;
    let good = tester(tolerant).test().await;
    let bad = tester(dropping).test().await;
    assert_eq!(good.verdict, ClientHelloToleranceVerdict::Tolerant);
    assert_eq!(bad.verdict, ClientHelloToleranceVerdict::Intolerant);
    assert_eq!(good.address, Some(tolerant.to_string()));
    assert_eq!(bad.address, Some(dropping.to_string()));

    let backend = |ip: &str, tolerance: PqClientHelloToleranceResult, score| {
        let mut pqc = crate::pqc::PqcReadinessScorer::assess(None, None, &[]);
        pqc.score = score;
        pqc.apply_client_hello_tolerance(tolerance);
        crate::scanner::inconsistency::SingleIpScanResult {
            ip: ip.parse().unwrap(),
            scan_result: crate::scanner::ScanResults {
                advanced: Some(crate::scanner::AdvancedResults {
                    pqc_readiness: Some(pqc),
                    ..Default::default()
                }),
                ..Default::default()
            },
            scan_duration_ms: 0,
            error: None,
        }
    };
    // The tolerant backend scores lower for other reasons (40 against 70 - 20),
    // so its assessment is the one reported for the fleet.
    let a = backend("192.0.2.1", good, 40);
    let b = backend("192.0.2.2", bad, 70);

    let advanced = crate::scanner::Scanner::conservative_advanced_results(&[&a, &b]).unwrap();

    let pqc = advanced.pqc_readiness.unwrap();
    let tolerance = pqc.client_hello_tolerance.as_ref().unwrap();
    assert_eq!(tolerance.verdict, ClientHelloToleranceVerdict::Intolerant);
    assert_eq!(tolerance.addresses.len(), 2);
    assert!(
        tolerance
            .details
            .contains(&format!("intolerant {dropping}"))
    );
    assert_eq!(
        pqc.score,
        40 - crate::pqc::readiness::CLIENT_HELLO_INTOLERANCE_PENALTY
    );
}

#[test]
fn merge_event_is_logged_with_the_verdict_and_address_count() {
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
        .with_writer(move || LogWriter(std::sync::Arc::clone(&writer_logs)))
        .finish();
    let _guard = crate::test_tracing::set_subscriber(subscriber);

    let merged = PqClientHelloToleranceResult::merge(&[
        at("192.0.2.1:443", ClientHelloToleranceVerdict::Tolerant),
        at(
            "192.0.2.2:443",
            ClientHelloToleranceVerdict::FragmentationIntolerant,
        ),
    ]);

    assert!(merged.is_some());
    let output = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
    assert!(output.contains(EVENT_MERGED), "{output}");
    assert!(
        output.contains("\"verdict\":\"fragmentation intolerant\""),
        "{output}"
    );
    assert!(output.contains("\"addresses\":2"), "{output}");
}

#[tokio::test]
async fn ml_dsa_only_server_answers_the_baseline_hello() {
    // A server holding only an ML-DSA certificate aborts with
    // handshake_failure unless the hello offers an ML-DSA signature scheme.
    let addr = crate::utils::test_support::spawn_ml_dsa_tls13_server(3);

    let result = tester(addr).test().await;

    assert_eq!(result.verdict, ClientHelloToleranceVerdict::Tolerant);
}
