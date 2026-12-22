//! End-to-end phase-order tests against a local STARTTLS SMTP server that,
//! like Postfix with `smtpd_client_new_tls_session_rate_limit`, answers
//! STARTTLS with `454 4.7.0` once it has accepted a few TLS sessions.

use super::{ScanContext, SilentProgressReporter};
use crate::application::ScanRequest;
use crate::utils::test_support::example_com_loopback_target;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

struct RateLimitedSmtpServer {
    port: u16,
    cert_der: Vec<u8>,
    tls_sessions: Arc<AtomicUsize>,
    allowed_sessions: Arc<AtomicUsize>,
}

fn tls_acceptor(cert_der: &[u8], key_der: &[u8]) -> openssl::ssl::SslAcceptor {
    use openssl::ssl::{SslAcceptor, SslMethod};
    let mut acceptor =
        SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).expect("acceptor should build");
    acceptor
        .set_private_key(&openssl::pkey::PKey::private_key_from_der(key_der).expect("key"))
        .expect("key should apply");
    acceptor
        .set_certificate(&openssl::x509::X509::from_der(cert_der).expect("cert"))
        .expect("certificate should apply");
    acceptor.build()
}

/// Reads one SMTP command line; `None` when the client went away.
fn read_command(reader: &mut BufReader<TcpStream>) -> Option<String> {
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line.trim_end().to_ascii_uppercase()),
    }
}

fn serve_smtp(
    stream: TcpStream,
    acceptor: &openssl::ssl::SslAcceptor,
    tls_sessions: &AtomicUsize,
    allowed_sessions: &AtomicUsize,
) -> Option<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut writer = stream.try_clone().ok()?;
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    writer.write_all(b"220 mx.example.com ESMTP\r\n").ok()?;
    loop {
        let command = read_command(&mut reader)?;
        if command.starts_with("EHLO") || command.starts_with("HELO") {
            writer
                .write_all(b"250-mx.example.com\r\n250-PIPELINING\r\n250 STARTTLS\r\n")
                .ok()?;
        } else if command == "STARTTLS" {
            if tls_sessions.fetch_add(1, Ordering::SeqCst)
                >= allowed_sessions.load(Ordering::SeqCst)
            {
                writer
                    .write_all(b"454 4.7.0 Error: too many new TLS sessions from 127.0.0.1\r\n")
                    .ok()?;
                continue;
            }
            writer.write_all(b"220 2.0.0 Ready to start TLS\r\n").ok()?;
            drop(reader);
            if let Ok(mut tls) = acceptor.accept(stream) {
                let mut buffer = [0u8; 256];
                while matches!(std::io::Read::read(&mut tls, &mut buffer), Ok(n) if n > 0) {}
            }
            return Some(());
        } else if command == "QUIT" {
            writer.write_all(b"221 2.0.0 Bye\r\n").ok()?;
            return Some(());
        } else {
            writer
                .write_all(b"502 5.5.2 Error: command not recognized\r\n")
                .ok()?;
        }
    }
}

/// Spawn the server; it upgrades the first `allowed_sessions` STARTTLS
/// requests and refuses every later one with `454 4.7.0`.
fn spawn_rate_limited_smtp_server(allowed_sessions: usize) -> RateLimitedSmtpServer {
    let identity = rcgen::generate_simple_self_signed(vec!["example.com".to_string()])
        .expect("identity should build");
    let cert_der = identity.cert.der().to_vec();
    let acceptor = Arc::new(tls_acceptor(
        &cert_der,
        &identity.signing_key.serialize_der(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener should bind");
    let port = listener.local_addr().expect("local address").port();
    let tls_sessions = Arc::new(AtomicUsize::new(0));
    let allowed_sessions = Arc::new(AtomicUsize::new(allowed_sessions));
    let (counter, limit) = (Arc::clone(&tls_sessions), Arc::clone(&allowed_sessions));
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let acceptor = Arc::clone(&acceptor);
            let (counter, limit) = (Arc::clone(&counter), Arc::clone(&limit));
            std::thread::spawn(move || serve_smtp(stream, &acceptor, &counter, &limit));
        }
    });
    RateLimitedSmtpServer {
        port,
        cert_der,
        tls_sessions,
        allowed_sessions,
    }
}

fn smtp_request() -> ScanRequest {
    let mut request = ScanRequest::default();
    request.starttls.smtp = true;
    request.scan.proto.enabled = true;
    request.scan.ciphers.each_cipher = true;
    request.scan.certs.analyze_certificates = true;
    request.connection.connect_timeout = Some(2);
    request.connection.socket_timeout = Some(2);
    request
}

fn context(server: &RateLimitedSmtpServer) -> ScanContext {
    ScanContext::new(
        example_com_loopback_target(server.port),
        Arc::new(smtp_request()),
        None,
        None,
    )
}

async fn scan(server: &RateLimitedSmtpServer) -> crate::scanner::ScanResults {
    let context = context(server);
    crate::scanner::builders::build_phase_orchestrator(Arc::new(SilentProgressReporter::new()))
        .execute(context)
        .await
        .expect("a rate-limited server must still produce a report")
}

#[tokio::test]
async fn certificate_survives_a_mail_server_that_rate_limits_tls_sessions() {
    // Enough sessions for protocol detection and the certificate fetch, far
    // fewer than the few hundred cipher probes.
    let server = spawn_rate_limited_smtp_server(40);
    let results = scan(&server).await;

    assert!(
        server.tls_sessions.load(Ordering::SeqCst) > 40,
        "the cipher phase must have hit the rate limit"
    );
    let chain = results
        .certificate_chain
        .as_ref()
        .expect("the certificate is fetched before cipher probes exhaust the rate limit");
    assert_eq!(chain.chain.certificates[0].der_bytes, server.cert_der);
}

#[tokio::test]
async fn rate_limited_cipher_enumeration_keeps_each_protocol_in_json() {
    use super::ScanPhase;
    let server = spawn_rate_limited_smtp_server(usize::MAX);
    let mut context = context(&server);
    super::ProtocolPhase::new()
        .execute(&mut context)
        .await
        .expect("protocol detection succeeds before the limit");
    let supported: Vec<_> = context
        .results
        .protocols
        .iter()
        .filter(|result| result.supported)
        .map(|result| result.protocol)
        .collect();
    assert!(!supported.is_empty(), "{:?}", context.results.protocols);

    // From now on every STARTTLS is refused with 454.
    server
        .allowed_sessions
        .store(server.tls_sessions.load(Ordering::SeqCst), Ordering::SeqCst);
    super::CipherPhase::new()
        .execute(&mut context)
        .await
        .expect("refused probes do not fail the phase");

    let json: serde_json::Value =
        serde_json::from_str(&context.results.to_json(false).expect("json")).expect("parse");
    for protocol in &supported {
        let summary = &context.results.ciphers[protocol];
        assert!(summary.not_enumerated(), "{protocol}: {summary:?}");
        let key = serde_json::to_value(protocol).expect("protocol key");
        let entry = &json["ciphers"][key.as_str().expect("string key")];
        assert_eq!(entry["supported_ciphers"], serde_json::json!([]), "{json}");
        assert!(entry["failed_probes"].as_u64().unwrap_or(0) > 0, "{entry}");
        assert!(
            context
                .results
                .scan_metadata
                .human_warnings
                .iter()
                .any(|warning| warning
                    .starts_with(&format!("{protocol} cipher suites not enumerated"))),
            "{:?}",
            context.results.scan_metadata.human_warnings
        );
    }
}
