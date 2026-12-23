//! A target that accepts TCP but never answers a ClientHello (a non-TLS
//! service waiting for the client, or a hung listener) is refused up front,
//! like testssl.sh's and sslyze's connectivity checks. Before the fix a
//! default scan ran every phase to its timeout (~265 s) and then "succeeded"
//! with every protocol reported as not supported and a grade.

use cipherrun::TlsError;
use cipherrun::application::ScanRequest;
use cipherrun::application::scan_request::ScanRequestStarttls;
use cipherrun::cli::Args;
use cipherrun::scanner::Scanner;
use cipherrun::scanner::probe_status::ErrorType;
use cipherrun::utils::network::Target;
use clap::Parser;
use std::net::{IpAddr, TcpListener};
use std::time::{Duration, Instant};

/// The request a plain `cipherrun <target>` builds (the default scan), with
/// 1 s timeouts.
fn request(target: String) -> ScanRequest {
    let args = Args::try_parse_from([
        "cipherrun",
        target.as_str(),
        "--allow-private",
        "--connect-timeout",
        "1",
        "--socket-timeout",
        "1",
        "--no-retry",
    ])
    .unwrap();
    args.to_scan_request().unwrap()
}

async fn refused(request: ScanRequest) -> TlsError {
    let started = Instant::now();
    let error = Scanner::new(request)
        .unwrap()
        .run()
        .await
        .expect_err("a silent target must not be scanned");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "took {:?}",
        started.elapsed()
    );
    error
}

#[tokio::test]
async fn default_scan_of_a_silent_target_fails_fast_with_a_timeout() {
    // The kernel accepts from the backlog; nobody ever reads or writes.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();

    let error = refused(request(format!("127.0.0.1:{port}"))).await;
    assert_eq!(
        error.to_string(),
        format!(
            "cannot connect to 127.0.0.1:{port} (connection accepted, but no reply to a TLS ClientHello; not a TLS/SSL service?)"
        )
    );
    assert!(matches!(
        error,
        TlsError::TargetUnreachable {
            timed_out: true,
            ..
        }
    ));

    // --probe-status reports the failure instead of erroring.
    let mut probe_only = request(format!("127.0.0.1:{port}"));
    probe_only.scan.prefs.probe_status = true;
    let results = Scanner::new(probe_only).unwrap().run().await.unwrap();
    let status = &results.scan_metadata.probe_status;
    assert!(!status.success);
    assert_eq!(status.error_type, Some(ErrorType::Timeout));
    assert!(results.protocols.is_empty());
    assert!(results.rating.is_none());
}

#[tokio::test]
async fn starttls_target_silent_before_the_greeting_fails_fast() {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();
    let mut smtp = request(format!("127.0.0.1:{port}"));
    smtp.starttls = ScanRequestStarttls {
        protocol: Some("smtp".to_string()),
        ..Default::default()
    };

    let error = refused(smtp).await;
    assert!(
        error
            .to_string()
            .contains("connection accepted, but no reply to the STARTTLS negotiation"),
        "{error}"
    );
    assert!(matches!(
        error,
        TlsError::TargetUnreachable {
            timed_out: true,
            ..
        }
    ));
}

/// TLS server on 127.0.0.1 and a silent listener on ::1 at the same port;
/// `None` when this host has no IPv6 loopback.
fn tls_v4_silent_v6() -> Option<(u16, TcpListener)> {
    use openssl::ssl::{SslAcceptor, SslMethod};
    let key = openssl::pkey::PKey::generate_ed25519().unwrap();
    let mut name = openssl::x509::X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "localhost").unwrap();
    let name = name.build();
    let mut cert = openssl::x509::X509::builder().unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&openssl::asn1::Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    cert.sign(&key, openssl::hash::MessageDigest::null())
        .unwrap();
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor.set_private_key(&key).unwrap();
    acceptor.set_certificate(&cert.build()).unwrap();
    let acceptor = std::sync::Arc::new(acceptor.build());
    let v4 = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = v4.local_addr().unwrap().port();
    let silent_v6 = TcpListener::bind(("::1", port)).ok()?;
    std::thread::spawn(move || {
        for stream in v4.incoming().flatten() {
            let acceptor = acceptor.clone();
            std::thread::spawn(move || {
                // Probes stop mid-handshake; the outcome does not matter.
                drop(acceptor.accept(stream));
            });
        }
    });
    Some((port, silent_v6))
}

#[tokio::test]
async fn multi_ip_scan_reports_a_silent_address_and_scans_the_others() {
    let Some((port, _silent_v6)) = tls_v4_silent_v6() else {
        return;
    };
    let mut protocols_only = request(format!("localhost:{port}"));
    protocols_only.scan.proto.enabled = true;
    protocols_only.scan.prefs.disable_rating = true;
    let scanner = Scanner::new(protocols_only).unwrap();
    let ips: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()];
    scanner.set_target(Target::with_ips("localhost".to_string(), port, ips).unwrap());

    let results = scanner.run().await.unwrap();
    assert!(results.protocols.iter().any(|p| p.supported));
    let report = results.scan_metadata.multi_ip_report.as_ref().unwrap();
    assert_eq!(report.failed_scans, 1);
    let silent = &report.per_ip_results[&"::1".parse::<IpAddr>().unwrap()];
    assert!(
        silent
            .error
            .as_deref()
            .is_some_and(|error| error.contains("no reply to a TLS ClientHello")),
        "{:?}",
        silent.error
    );
}
