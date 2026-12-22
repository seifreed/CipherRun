//! A multi-address scan of a reachable host reports the connectivity
//! preflight truthfully: "not attempted" when no address ran it (it only runs
//! for --probe-status, --pre-handshake or --ocsp), success when each did.
//! Before the fix the aggregate claimed the preflight had failed.

use cipherrun::cli::{Args, ScanArgs};
use cipherrun::scanner::Scanner;
use cipherrun::scanner::probe_status::ErrorType;
use cipherrun::utils::network::Target;
use std::net::IpAddr;

/// TLS server reachable on 127.0.0.1 and ::1 at the same port; `None` when
/// this host has no IPv6 loopback.
fn dual_stack_server() -> Option<u16> {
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
    let v4 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = v4.local_addr().unwrap().port();
    let v6 = std::net::TcpListener::bind(("::1", port)).ok()?;
    for listener in [v4, v6] {
        let acceptor = acceptor.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let acceptor = acceptor.clone();
                std::thread::spawn(move || {
                    // Probes stop mid-handshake; the outcome does not matter.
                    drop(acceptor.accept(stream));
                });
            }
        });
    }
    Some(port)
}

async fn scan(port: u16, probe_status: bool) -> cipherrun::scanner::ScanResults {
    let args = Args {
        target: Some(format!("localhost:{port}")),
        scan: ScanArgs {
            protocols: true,
            disable_rating: true,
            probe_status,
            ..Default::default()
        },
        ..Default::default()
    };
    let scanner = Scanner::new(args.to_scan_request().unwrap()).unwrap();
    let ips: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()];
    scanner.set_target(Target::with_ips("localhost".to_string(), port, ips).unwrap());
    scanner.run().await.unwrap()
}

#[tokio::test]
async fn multi_ip_scan_without_preflight_reports_it_not_attempted() {
    let Some(port) = dual_stack_server() else {
        return;
    };
    let results = scan(port, false).await;
    assert!(
        results.protocols.iter().any(|p| p.supported),
        "scan connected"
    );
    let status = &results.scan_metadata.probe_status;
    assert_eq!(
        status.error_type,
        Some(ErrorType::NotAttempted),
        "{status:?}"
    );
    assert!(!status.error.as_deref().unwrap_or("").contains("failed"));
    assert_eq!(status.attempts, 0);
}

#[tokio::test]
async fn multi_ip_scan_with_preflight_reports_each_address_reached() {
    let Some(port) = dual_stack_server() else {
        return;
    };
    let status = scan(port, true).await.scan_metadata.probe_status;
    assert!(status.success, "{status:?}");
    assert_eq!(status.error, None);
    assert_eq!(status.attempts, 2);
}
