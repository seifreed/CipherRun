use super::*;
use crate::vulnerabilities::test_support::{localhost_target, offered_cipher_suites};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// rustls server on loopback that serves `max_accepts` connections, each
/// limited to `versions` and the cipher suites `keep` selects.
async fn spawn_rustls_server(
    versions: &[&'static rustls::SupportedProtocolVersion],
    keep: fn(rustls::CipherSuite) -> bool,
    max_accepts: usize,
) -> (u16, tokio::task::JoinHandle<()>) {
    let _ = crate::utils::rustls_provider::install_default();
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test listener should bind");
    let port = listener.local_addr().expect("listener address").port();
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("test certificate should generate");
    let mut provider = crate::utils::rustls_provider::default_provider();
    provider.cipher_suites.retain(|suite| keep(suite.suite()));
    let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .expect("server versions should be valid")
        .with_no_client_auth()
        .with_single_cert(
            vec![generated.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                generated.signing_key.serialize_der(),
            )),
        )
        .expect("test server config should build");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
    let server = tokio::spawn(async move {
        for _ in 0..max_accepts {
            let (stream, _) = listener.accept().await.expect("prober should connect");
            // Probes that offer no common suite fail the handshake by design.
            let _ = acceptor.accept(stream).await;
        }
    });
    (port, server)
}

fn tls13_target(port: u16, unreachable_first: bool) -> Target {
    let mut ips = vec![std::net::IpAddr::from([127, 0, 0, 1])];
    if unreachable_first {
        // Nothing listens on this port over IPv6 loopback.
        ips.insert(0, std::net::IpAddr::from(std::net::Ipv6Addr::LOCALHOST));
    }
    Target::with_ips("localhost".to_string(), port, ips).expect("loopback target")
}

#[derive(Clone)]
struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn negotiated_tls13_or_non_schannel_suite_rules_out_schannel() {
    assert!(matches!(
        classify_negotiated(true, "TLS_AES_128_GCM_SHA256"),
        StackFingerprint::NotAffected(details) if details.contains("TLS 1.3")
    ));
    assert!(matches!(
        classify_negotiated(false, "ECDHE-ECDSA-CHACHA20-POLY1305"),
        StackFingerprint::NotAffected(details) if details.contains("CHACHA20")
    ));
    assert_eq!(
        classify_negotiated(false, "ECDHE-RSA-AES256-SHA384"),
        StackFingerprint::SchannelCompatible("ECDHE-RSA-AES256-SHA384".to_string())
    );
}

#[test]
fn ip_verdicts_never_claim_vulnerable_and_need_evidence_to_clear() {
    let not_affected = StackFingerprint::NotAffected("clean".to_string());
    assert_eq!(
        classify_ip(not_affected, CipherProbeStatus::Inconclusive),
        WinshockIpVerdict::NotVulnerable("clean".to_string())
    );

    let compatible = || StackFingerprint::SchannelCompatible("AES128-SHA256".to_string());
    assert!(matches!(
        classify_ip(compatible(), CipherProbeStatus::Supported),
        WinshockIpVerdict::NotVulnerable(details) if details.contains("MS14-066")
    ));
    assert!(matches!(
        classify_ip(compatible(), CipherProbeStatus::NotSupported),
        WinshockIpVerdict::Suspect(details) if details.contains("AES128-SHA256")
    ));
    assert!(matches!(
        classify_ip(compatible(), CipherProbeStatus::Inconclusive),
        WinshockIpVerdict::Unknown(details) if details.contains("no conclusive answer")
    ));
    assert!(matches!(
        classify_ip(StackFingerprint::HandshakeFailed, CipherProbeStatus::NotSupported),
        WinshockIpVerdict::Suspect(details) if details.contains("no TLS handshake")
    ));
    assert!(matches!(
        classify_ip(
            StackFingerprint::HandshakeFailed,
            CipherProbeStatus::Supported
        ),
        WinshockIpVerdict::NotVulnerable(_)
    ));
}

#[test]
fn tester_configuration_is_preserved() {
    let tester = WinshockTester::new(localhost_target(443))
        .with_sni(Some("vhost.example.test".to_string()))
        .with_starttls(
            Some(crate::starttls::StarttlsProtocol::SMTP),
            Some("mail.example.test".to_string()),
            true,
        );

    assert_eq!(tester.sni_hostname.as_deref(), Some("vhost.example.test"));
    assert!(matches!(
        tester.starttls,
        Some(crate::starttls::StarttlsProtocol::SMTP)
    ));
    assert_eq!(
        tester.starttls_hostname.as_deref(),
        Some("mail.example.test")
    );
    assert!(tester.starttls_server_mode);
}

#[tokio::test]
async fn cancelled_fingerprint_task_maps_to_a_domain_error() {
    let task = tokio::spawn(async {});
    task.abort();
    let join_error = task.await.expect_err("aborted task should fail to join");

    let error = map_fingerprint_task_result(Err(join_error))
        .expect_err("join failure should become a domain error");
    assert!(error.to_string().contains("Winshock blocking task failed"));
}

#[tokio::test]
async fn target_without_addresses_is_an_error() {
    let target = Target {
        hostname: "localhost".to_string(),
        port: 443,
        ip_addresses: Vec::new(),
    };

    let error = WinshockTester::new(target)
        .test()
        .await
        .expect_err("no address to probe");
    assert!(matches!(error, crate::TlsError::NoSocketAddresses));
}

#[tokio::test]
async fn inactive_target_is_inconclusive_and_logs_the_connect_failure() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let logs = Arc::new(Mutex::new(Vec::new()));
    let writer_logs = Arc::clone(&logs);
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || LogWriter(Arc::clone(&writer_logs)))
        .finish();
    let _guard = crate::test_tracing::set_subscriber(subscriber);

    let result = WinshockTester::new(localhost_target(port))
        .test()
        .await
        .expect("an unreachable target is classified, not an error");

    assert!(result.inconclusive, "{result:?}");
    assert!(result.details.contains("inconclusive"), "{result:?}");
    let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
    assert!(
        logs.contains("winshock.fingerprint.connect_failed"),
        "{logs}"
    );
    assert!(logs.contains("\"level\":\"DEBUG\""), "{logs}");
}

#[tokio::test]
async fn tls13_server_is_not_vulnerable_without_a_cipher_probe() {
    let (port, server) = spawn_rustls_server(&[&rustls::version::TLS13], |_| true, 1).await;

    let result = WinshockTester::new(tls13_target(port, false))
        .test()
        .await
        .expect("TLS 1.3 handshake should be classified");
    server.await.expect("server should finish");

    assert!(!result.inconclusive, "{result:?}");
    assert!(result.details.contains("TLS 1.3"), "{result:?}");
}

#[tokio::test]
async fn schannel_compatible_server_without_ms14_066_suites_is_inconclusive() {
    let (port, server) = spawn_rustls_server(
        &[&rustls::version::TLS12],
        |suite| suite == rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        2,
    )
    .await;

    let result = WinshockTester::new(localhost_target(port))
        .test()
        .await
        .expect("TLS 1.2 handshake should be classified");
    server.await.expect("server should finish");

    assert!(result.inconclusive, "{result:?}");
    assert!(
        result.details.contains("ECDHE-ECDSA-AES128-GCM-SHA256"),
        "{result:?}"
    );
}

#[tokio::test]
async fn server_accepting_ms14_066_suites_is_not_vulnerable() {
    // Answers a ClientHello that offers only the MS14-066 suites with a
    // ServerHello and drops every other connection, so the fingerprint
    // handshake fails while the patch-suite probe succeeds.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut hello = vec![0; 16_384];
            let read = socket.read(&mut hello).await.unwrap();
            let offered = offered_cipher_suites(&hello[..read]);
            if offered.contains(&0x009c) && !offered.contains(&0x1301) {
                let mut body = vec![0x03, 0x03];
                body.extend_from_slice(&[0; 32]);
                body.extend_from_slice(&[0x00, 0x00, 0x9c, 0x00]);
                let mut handshake = vec![0x02, 0x00, 0x00, body.len() as u8];
                handshake.extend_from_slice(&body);
                let mut record = vec![0x16, 0x03, 0x03, 0x00, handshake.len() as u8];
                record.extend_from_slice(&handshake);
                socket.write_all(&record).await.unwrap();
            }
        }
    });

    let result = WinshockTester::new(localhost_target(port))
        .test()
        .await
        .expect("probe should be classified");
    server.await.expect("server should finish");

    assert!(!result.inconclusive, "{result:?}");
    assert!(result.details.contains("MS14-066 update"), "{result:?}");
}

#[tokio::test]
async fn only_the_first_ip_is_probed() {
    // The scanner runs one scan per address; within it the probe only
    // connects to the first one, so a dead first address is inconclusive
    // even though the second address answers.
    let (port, server) = spawn_rustls_server(&[&rustls::version::TLS13], |_| true, 1).await;
    let first_only = WinshockTester::new(tls13_target(port, true))
        .test()
        .await
        .expect("first IP should be classified");
    server.abort();
    assert!(first_only.inconclusive, "{first_only:?}");
}

/// Regression: the fingerprint handshake used OpenSSL's default client
/// policy, so a TLS 1.0-only server (an unpatched Windows Server 2008 R2
/// default) was reported as "no TLS handshake completed".
#[test]
fn legacy_only_server_is_fingerprinted() {
    let acceptor = crate::vulnerabilities::test_support::legacy_cipher_acceptor(
        openssl::ssl::SslVersion::TLS1,
        "ECDHE-ECDSA-AES128-SHA",
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        acceptor.accept(socket).is_ok()
    });
    let stream = std::net::TcpStream::connect(address).unwrap();

    let fingerprint = openssl_fingerprint("localhost", false, stream).unwrap();

    assert!(server.join().unwrap());
    assert!(
        matches!(&fingerprint, StackFingerprint::SchannelCompatible(cipher) if cipher == "ECDHE-ECDSA-AES128-SHA"),
        "{fingerprint:?}"
    );
}
