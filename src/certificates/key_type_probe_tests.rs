use super::*;
use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::ssl::{SslAcceptor, SslMethod as ServerMethod};
use openssl::x509::{X509, X509NameBuilder};

/// A certificate key a test server holds.
#[derive(Debug, Clone, Copy)]
pub(crate) enum TestKey {
    /// RSA with this modulus size.
    Rsa(u32),
    /// ECDSA P-256.
    Ecdsa,
    Ed25519,
}

fn key(key: TestKey) -> PKey<Private> {
    match key {
        TestKey::Rsa(bits) => PKey::from_rsa(Rsa::generate(bits).expect("RSA key")).expect("RSA"),
        TestKey::Ecdsa => {
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
            PKey::from_ec_key(EcKey::generate(&group).expect("EC key")).expect("EC")
        }
        TestKey::Ed25519 => PKey::generate_ed25519().expect("Ed25519 key"),
    }
}

/// A self-signed `CN=localhost` certificate (SAN `localhost`) for `pkey`.
pub(crate) fn self_signed(pkey: &PKey<Private>) -> X509 {
    let mut name = X509NameBuilder::new().expect("name builder");
    name.append_entry_by_text("CN", "localhost").expect("CN");
    let name = name.build();
    let mut cert = X509::builder().expect("x509 builder");
    cert.set_version(2).expect("version");
    cert.set_subject_name(&name).expect("subject");
    cert.set_issuer_name(&name).expect("issuer");
    cert.set_pubkey(pkey).expect("public key");
    cert.set_not_before(&Asn1Time::days_from_now(0).expect("not before"))
        .expect("set not before");
    cert.set_not_after(&Asn1Time::days_from_now(30).expect("not after"))
        .expect("set not after");
    let san = openssl::x509::extension::SubjectAlternativeName::new()
        .dns("localhost")
        .build(&cert.x509v3_context(None, None))
        .expect("SAN");
    cert.append_extension(san).expect("append SAN");
    let digest = if pkey.id() == openssl::pkey::Id::ED25519 {
        MessageDigest::null()
    } else {
        MessageDigest::sha256()
    };
    cert.sign(pkey, digest).expect("sign");
    cert.build()
}

/// Spawn an OpenSSL server (TLS 1.2 and 1.3) holding one certificate per
/// key in `keys`, answering `connections` handshakes; OpenSSL picks the
/// certificate matching each client's signature schemes and suites.
pub(crate) fn spawn_multi_certificate_server(
    keys: &[TestKey],
    connections: usize,
) -> std::net::SocketAddr {
    spawn_server(keys, connections, None)
}

/// Like `spawn_multi_certificate_server`, signing only with `sigalgs`.
fn spawn_server(
    keys: &[TestKey],
    connections: usize,
    sigalgs: Option<&str>,
) -> std::net::SocketAddr {
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(ServerMethod::tls()).expect("acceptor");
    acceptor.set_security_level(0);
    acceptor
        .set_cipher_list("aRSA:aECDSA:@SECLEVEL=0")
        .expect("cipher list");
    if let Some(sigalgs) = sigalgs {
        acceptor.set_sigalgs_list(sigalgs).expect("sigalgs");
    }
    for test_key in keys {
        let pkey = key(*test_key);
        acceptor
            .set_certificate(&self_signed(&pkey))
            .expect("certificate");
        acceptor.set_private_key(&pkey).expect("private key");
    }
    let acceptor = acceptor.build();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
    let addr = listener.local_addr().expect("listener address");
    std::thread::spawn(move || {
        for stream in listener.incoming().take(connections).flatten() {
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("read timeout");
            // Probes for a key type the server lacks fail the handshake.
            let _ = acceptor.accept(stream);
        }
    });
    addr
}

fn probe(addr: std::net::SocketAddr) -> KeyTypeProbe {
    KeyTypeProbe {
        target: crate::utils::test_support::localhost_target(addr.port()),
        sni: None,
        starttls: None,
        starttls_hostname: None,
        starttls_server_mode: false,
        timeout: Duration::from_secs(5),
    }
}

fn leaf_key(chain: &KeyTypeChain) -> String {
    crate::certificates::parser::CertificateParser::parse_certificate(&chain.ders[0])
        .expect("leaf parses")
        .public_key_algorithm
}

#[tokio::test]
async fn each_key_type_probe_gets_that_key_types_certificate() {
    let addr =
        spawn_multi_certificate_server(&[TestKey::Rsa(2048), TestKey::Ecdsa, TestKey::Ed25519], 3);
    let probe = probe(addr);
    let rsa = probe
        .fetch(CertificateKeyType::Rsa)
        .await
        .expect("RSA probe runs")
        .expect("server holds an RSA certificate");
    assert_eq!(leaf_key(&rsa), "rsaEncryption");
    assert!(rsa.staple.is_none(), "a self-signed leaf is never stapled");
    let ecdsa = probe
        .fetch(CertificateKeyType::Ecdsa)
        .await
        .expect("ECDSA probe runs")
        .expect("server holds an ECDSA certificate");
    assert_eq!(leaf_key(&ecdsa), "id-ecPublicKey");
    let eddsa = probe
        .fetch(CertificateKeyType::EdDsa)
        .await
        .expect("EdDSA probe runs")
        .expect("server holds an Ed25519 certificate");
    assert_eq!(leaf_key(&eddsa), "ed25519");
}

/// A server that signs RSA only with PKCS#1 v1.5, which TLS 1.3 does not
/// allow in CertificateVerify, refuses the TLS 1.3 RSA handshake and serves
/// its RSA certificate over TLS 1.2, as Imperva does
/// (miregistrocivil.gob.mx).
#[tokio::test]
async fn an_rsa_certificate_served_only_over_tls12_is_found() {
    let addr = spawn_server(
        &[TestKey::Rsa(2048), TestKey::Ecdsa],
        2,
        Some("ecdsa_secp256r1_sha256:rsa_pkcs1_sha256"),
    );
    let rsa = probe(addr)
        .fetch(CertificateKeyType::Rsa)
        .await
        .expect("RSA probe runs")
        .expect("server serves its RSA certificate over TLS 1.2");
    assert_eq!(leaf_key(&rsa), "rsaEncryption");
}

#[tokio::test]
async fn a_key_type_the_server_lacks_yields_no_chain() {
    let addr = spawn_multi_certificate_server(&[TestKey::Ecdsa], 2);
    let chain = probe(addr)
        .fetch(CertificateKeyType::Rsa)
        .await
        .expect("probe runs");
    assert!(chain.is_none());
}

#[tokio::test]
async fn an_unreachable_server_is_a_probe_error() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("address");
    drop(listener);
    assert!(probe(addr).fetch(CertificateKeyType::Rsa).await.is_err());
    let mut no_address = probe(addr);
    no_address.target.ip_addresses.clear();
    assert!(matches!(
        no_address.fetch(CertificateKeyType::Rsa).await,
        Err(crate::TlsError::NoSocketAddresses)
    ));
}

/// Regression: a reset handshake read as a key type the server lacks, so
/// a chain it serves was dropped without a word. A reset it keeps (twice
/// here, for the TLS 1.3 and the TLS 1.2 handshake) is now an error.
#[tokio::test]
async fn a_reset_handshake_is_a_probe_error_not_a_missing_key_type() {
    let upstream = spawn_multi_certificate_server(&[TestKey::Rsa(2048), TestKey::Ecdsa], 1);
    let addr = crate::utils::test_support::spawn_reset_proxy(upstream, &[0, 1]).await;
    let error = probe(addr)
        .fetch(CertificateKeyType::Ecdsa)
        .await
        .expect_err("a reset is no answer");
    assert!(
        crate::utils::backend_pacer::is_connection_reset(&error),
        "{error}"
    );
}

/// While the backend throttles this client, a reset handshake runs again
/// after the shared pause and finds the chain.
#[tokio::test]
async fn a_throttled_reset_handshake_runs_again() {
    let upstream = spawn_multi_certificate_server(&[TestKey::Rsa(2048), TestKey::Ecdsa], 1);
    let addr = crate::utils::test_support::spawn_reset_proxy(upstream, &[0]).await;
    let _pacer = crate::utils::test_support::fast_backend_pacer(addr);
    let ecdsa = probe(addr)
        .fetch(CertificateKeyType::Ecdsa)
        .await
        .expect("ECDSA probe runs")
        .expect("server holds an ECDSA certificate");
    assert_eq!(leaf_key(&ecdsa), "id-ecPublicKey");
}

/// A server that never answers the hello is a timeout, not a key type it
/// lacks.
#[tokio::test]
async fn a_silent_server_is_a_probe_timeout() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let mut silent = probe(listener.local_addr().expect("address"));
    silent.timeout = Duration::from_millis(200);
    assert!(matches!(
        silent.fetch(CertificateKeyType::Rsa).await,
        Err(crate::TlsError::Timeout { .. })
    ));
}

#[test]
fn key_types_are_named_by_their_algorithms() {
    for (algorithm, key_type) in [
        ("rsaEncryption", Some(CertificateKeyType::Rsa)),
        ("rsassaPss", Some(CertificateKeyType::Rsa)),
        ("id-ecPublicKey", Some(CertificateKeyType::Ecdsa)),
        ("ed25519", Some(CertificateKeyType::EdDsa)),
        ("ed448", Some(CertificateKeyType::EdDsa)),
        ("dsaEncryption", None),
        ("ML-DSA-65", None),
    ] {
        assert_eq!(CertificateKeyType::of_algorithm(algorithm), key_type);
    }
    let labels: Vec<_> = CertificateKeyType::ALL
        .iter()
        .map(|key_type| key_type.label())
        .collect();
    assert_eq!(labels, ["RSA", "ECDSA", "EdDSA"]);
}

#[tokio::test]
async fn a_failed_probe_task_is_reported() {
    let task = tokio::spawn(std::future::pending::<()>());
    task.abort();
    let error = task.await.expect_err("aborted task");
    assert!(
        task_failed(error)
            .to_string()
            .contains("key type probe task failed")
    );
}
