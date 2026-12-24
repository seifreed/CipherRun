//! A server whose certificate key is a Debian OpenSSL weak key
//! (CVE-2008-0166) is reported and graded F; the same server with a sound key
//! is not.

use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::ssl::{SslAcceptor, SslMethod};
use openssl::x509::{X509Builder, X509NameBuilder};
use std::process::Command;

/// Debian openssl-blacklist 0.5-3 examples/bad_rsa_4096.pem: a 4096-bit key
/// listed in blacklist.RSA-4096.
const WEAK_RSA_4096: &[u8] =
    include_bytes!("../src/vulnerabilities/testdata/debian/bad_rsa_4096.pem");

/// Serve TLS on a loopback port with a fresh SHA-256 self-signed
/// `CN=localhost` certificate for `key`, until the test process exits.
fn spawn_server(key: PKey<Private>) -> u16 {
    let mut name = X509NameBuilder::new().expect("name builder");
    name.append_entry_by_text("CN", "localhost").expect("CN");
    let name = name.build();
    let mut cert = X509Builder::new().expect("x509 builder");
    cert.set_version(2).expect("version");
    cert.set_subject_name(&name).expect("subject");
    cert.set_issuer_name(&name).expect("issuer");
    cert.set_pubkey(&key).expect("public key");
    cert.set_not_before(&Asn1Time::days_from_now(0).expect("not before"))
        .expect("set not before");
    cert.set_not_after(&Asn1Time::days_from_now(1).expect("not after"))
        .expect("set not after");
    cert.sign(&key, MessageDigest::sha256()).expect("sign");

    let mut acceptor = SslAcceptor::mozilla_modern_v5(SslMethod::tls()).expect("acceptor");
    acceptor.set_private_key(&key).expect("private key");
    acceptor
        .set_certificate(&cert.build())
        .expect("certificate");
    let acceptor = acceptor.build();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
    let port = listener.local_addr().expect("listener address").port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let acceptor = acceptor.clone();
            std::thread::spawn(move || {
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                    .expect("read timeout");
                // Probes of unsupported protocols and suites fail the handshake.
                let _ = acceptor.accept(stream);
            });
        }
    });
    port
}

/// Scan the server with trust ignored and return the JSON results.
fn scan(key: PKey<Private>) -> serde_json::Value {
    let port = spawn_server(key);
    let output_dir = tempfile::tempdir().expect("temp dir");
    let json_path = output_dir.path().join("scan.json");
    let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
        .args([&format!("127.0.0.1:{port}"), "--allow-private"])
        .args(["--no-check-certificate", "--connect-timeout", "5"])
        .args(["--json", &json_path.to_string_lossy()])
        .output()
        .expect("CLI should execute");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    serde_json::from_slice(&std::fs::read(&json_path).expect("JSON written")).expect("JSON parses")
}

fn leaf(results: &serde_json::Value) -> &serde_json::Value {
    &results["certificate_chain"]["chain"]["certificates"][0]
}

#[test]
fn a_debian_weak_certificate_key_is_reported_and_grades_f() {
    let key = PKey::from_rsa(Rsa::private_key_from_pem(WEAK_RSA_4096).expect("fixture key"))
        .expect("fixture pkey");
    let results = scan(key);
    assert_eq!(leaf(&results)["debian_weak_key"], true, "{results}");
    let rating = &results["rating"]["ssl_rating"];
    assert_eq!(rating["grade"], "F", "{rating}");
    assert_eq!(rating["key_exchange_score"], 0, "{rating}");
    assert!(
        rating["warnings"]
            .as_array()
            .expect("warnings")
            .iter()
            .any(|warning| warning
                .as_str()
                .is_some_and(|text| text.contains("CVE-2008-0166"))),
        "{rating}"
    );
}

#[test]
fn a_sound_certificate_key_is_not_flagged() {
    let key = PKey::from_rsa(Rsa::generate(4096).expect("RSA key")).expect("pkey");
    let results = scan(key);
    assert_eq!(leaf(&results)["debian_weak_key"], false, "{results}");
    let rating = &results["rating"]["ssl_rating"];
    assert_ne!(rating["grade"], "F", "{rating}");
    assert_ne!(rating["key_exchange_score"], 0, "{rating}");
}
