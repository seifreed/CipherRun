use super::ClientSimulator;
use crate::utils::network::Target;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::x509::{X509, X509NameBuilder};

fn self_signed_certificate(key: &PKey<Private>) -> Vec<u8> {
    let mut name = X509NameBuilder::new().expect("certificate name builder should initialize");
    name.append_entry_by_text("CN", "coverage.example.test")
        .expect("certificate name should be valid");
    let name = name.build();
    let mut certificate = X509::builder().expect("certificate builder should initialize");
    certificate
        .set_subject_name(&name)
        .expect("certificate subject should be set");
    certificate
        .set_issuer_name(&name)
        .expect("certificate issuer should be set");
    certificate
        .set_pubkey(key)
        .expect("certificate public key should be set");
    certificate
        .set_not_before(openssl::asn1::Asn1Time::days_from_now(0).unwrap().as_ref())
        .expect("certificate start should be set");
    certificate
        .set_not_after(openssl::asn1::Asn1Time::days_from_now(1).unwrap().as_ref())
        .expect("certificate expiry should be set");
    certificate
        .sign(key, MessageDigest::sha256())
        .expect("certificate should be signed");
    certificate
        .build()
        .to_der()
        .expect("certificate should serialize")
}

#[tokio::test]
async fn popular_client_simulation_visits_profiles_without_network_access() {
    let target = Target {
        hostname: "localhost".to_string(),
        port: 443,
        ip_addresses: Vec::new(),
    };

    let results = ClientSimulator::new(target)
        .simulate_popular_clients()
        .await
        .expect("bundled client database should load");

    assert!(
        !results.is_empty(),
        "the bundled database should include popular families"
    );
    assert!(results.iter().all(|result| !result.success));
    assert!(results.iter().all(|result| {
        result
            .error
            .as_deref()
            .is_some_and(|error| error.contains("No socket addresses"))
    }));
}

#[tokio::test]
async fn absent_popular_client_profile_is_skipped() {
    let target = Target {
        hostname: "localhost".to_string(),
        port: 443,
        ip_addresses: Vec::new(),
    };

    let result = ClientSimulator::new(target)
        .simulate_optional_client(None)
        .await;

    assert!(result.is_none());
}

#[test]
fn certificate_key_parser_falls_back_when_rsa_public_key_der_is_invalid() {
    let key = PKey::from_rsa(openssl::rsa::Rsa::generate(1024).unwrap()).unwrap();
    let mut der = self_signed_certificate(&key);
    let rsa_oid = [
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    ];
    let oid_end = der
        .windows(rsa_oid.len())
        .position(|window| window == rsa_oid)
        .expect("RSA algorithm OID should exist")
        + rsa_oid.len();
    let null_end = oid_end
        + der[oid_end..]
            .windows(2)
            .position(|window| window == [0x05, 0x00])
            .expect("RSA algorithm parameters should contain NULL")
        + 2;
    let bit_string_tag = null_end;
    assert_eq!(der[bit_string_tag], 0x03);
    let length_offset = bit_string_tag + 1;
    // A 1024-bit RSA key's BIT STRING is longer than 127 bytes, so its DER
    // length uses the long form: 0x80 | count, then the length bytes.
    let first_length_byte = der[length_offset];
    assert_ne!(first_length_byte & 0x80, 0, "long-form DER length");
    let length_bytes = usize::from(first_length_byte & 0x7f);
    let content_length = der[length_offset + 1..length_offset + 1 + length_bytes]
        .iter()
        .fold(0usize, |length, byte| (length << 8) | usize::from(*byte));
    let content_offset = length_offset + 1 + length_bytes;
    let rsa_key_offset = content_offset + 1;
    assert_eq!(
        der[rsa_key_offset], 0x30,
        "RSA key should use a DER sequence"
    );
    der[rsa_key_offset] = 0xff;

    let cert_der = rustls_pki_types::CertificateDer::from(der);
    let fallback_bits = (content_length - 1) * 8;
    assert_eq!(
        ClientSimulator::extract_certificate_info(&cert_der).as_deref(),
        Some(format!("RSA {fallback_bits} (SHA256)").as_str())
    );
}

#[test]
fn certificate_key_parser_reports_and_logs_unknown_ec_curve_size() {
    let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::SECP224R1).unwrap();
    let key = PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap();
    let cert_der = rustls_pki_types::CertificateDer::from(self_signed_certificate(&key));
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(std::io::sink)
        .finish();

    let result = crate::test_tracing::with_subscriber(subscriber, || {
        ClientSimulator::extract_certificate_info(&cert_der)
    });

    assert_eq!(result.as_deref(), Some("ECDSA unknown curve (SHA256)"));
}

/// Loopback rustls server that selects from `alpn` (an empty list disables
/// ALPN) and returns whether its handshake completed.
async fn alpn_server(alpn: &[&[u8]]) -> (Target, tokio::task::JoinHandle<bool>) {
    let _ = crate::utils::rustls_provider::install_default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test listener should bind");
    let port = listener.local_addr().expect("listener address").port();
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("test certificate should generate");
    let mut server_config = crate::utils::rustls_provider::test_config::server_builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![generated.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                generated.signing_key.serialize_der(),
            )),
        )
        .expect("test server config should build");
    server_config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_config));
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("client connects");
        acceptor.accept(stream).await.is_ok()
    });
    let target = Target::with_ips(
        "localhost".to_string(),
        port,
        vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
    )
    .expect("loopback target");
    (target, server)
}

fn bundled_profile(name_prefix: &str) -> crate::data::client_data::ClientProfile {
    crate::data::client_data::client_db()
        .expect("client database")
        .current_clients()
        .into_iter()
        .find(|profile| profile.name.starts_with(name_prefix))
        .expect("bundled client database should have the current profile")
        .clone()
}

#[tokio::test]
async fn browser_profile_negotiates_its_alpn() {
    let (target, server) = alpn_server(&[b"h2", b"http/1.1"]).await;
    let result = ClientSimulator::new(target)
        .simulate_client(&bundled_profile("Chromium 137"))
        .await;
    assert!(server.await.expect("server task"));
    assert!(result.success, "simulation failed: {:?}", result.error);
    assert_eq!(result.alpn.as_deref(), Some("h2"));
}

#[tokio::test]
async fn http11_only_profile_is_refused_by_strict_h2_server() {
    // Android 13/14 offers only http/1.1; a server that requires h2 refuses
    // it with no_application_protocol, as it would the real client.
    let (target, server) = alpn_server(&[b"h2"]).await;
    let result = ClientSimulator::new(target)
        .simulate_client(&bundled_profile("Android 13/14"))
        .await;
    assert!(!server.await.expect("server task"));
    assert!(!result.success);
    assert!(!result.inconclusive, "an ALPN refusal is a real failure");
    assert!(
        result
            .error
            .as_deref()
            .is_some_and(|error| error.contains("NoApplicationProtocol")),
        "got: {:?}",
        result.error
    );
}

#[tokio::test]
async fn profile_without_alpn_reports_none() {
    let (target, server) = alpn_server(&[b"h2", b"http/1.1"]).await;
    let result = ClientSimulator::new(target)
        .simulate_client(&bundled_profile("OpenSSL 3.5"))
        .await;
    assert!(server.await.expect("server task"));
    assert!(result.success, "simulation failed: {:?}", result.error);
    assert_eq!(result.alpn, None);
}

/// `subject`'s certificate for `key`, issued by `issuer` with `digest`.
fn issued_certificate(
    subject: &str,
    key: &PKey<Private>,
    issuer: (&str, &PKey<Private>),
    digest: MessageDigest,
) -> Vec<u8> {
    let name = |cn: &str| {
        let mut builder = X509NameBuilder::new().expect("name builder");
        builder.append_entry_by_text("CN", cn).expect("CN");
        builder.build()
    };
    let mut cert = X509::builder().expect("certificate builder");
    cert.set_version(2).expect("version");
    cert.set_subject_name(&name(subject)).expect("subject");
    cert.set_issuer_name(&name(issuer.0)).expect("issuer");
    cert.set_pubkey(key).expect("public key");
    cert.set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).expect("start"))
        .expect("not before");
    cert.set_not_after(&openssl::asn1::Asn1Time::days_from_now(30).expect("end"))
        .expect("not after");
    cert.sign(issuer.1, digest).expect("sign");
    cert.build().to_der().expect("DER")
}

/// Loopback rustls server presenting an ECDSA P-256 leaf whose issuing CA
/// signed it with SHA-1; it answers `connections` handshakes.
async fn sha1_signed_leaf_server(connections: usize) -> (Target, tokio::task::JoinHandle<()>) {
    let _ = crate::utils::rustls_provider::install_default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test listener should bind");
    let port = listener.local_addr().expect("listener address").port();
    let ca_key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap();
    let leaf_key = PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap();
    let ca = issued_certificate(
        "SHA1 CA",
        &ca_key,
        ("SHA1 CA", &ca_key),
        MessageDigest::sha1(),
    );
    let leaf = issued_certificate(
        "localhost",
        &leaf_key,
        ("SHA1 CA", &ca_key),
        MessageDigest::sha1(),
    );
    let server_config = crate::utils::rustls_provider::test_config::server_builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.into(), ca.into()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                leaf_key.private_key_to_pkcs8().unwrap(),
            )),
        )
        .expect("test server config should build");
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_config));
    let server = tokio::spawn(async move {
        for _ in 0..connections {
            let (stream, _) = listener.accept().await.expect("client connects");
            assert!(acceptor.accept(stream).await.is_ok(), "handshake completes");
        }
    });
    let target = Target::with_ips(
        "localhost".to_string(),
        port,
        vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
    )
    .expect("loopback target");
    (target, server)
}

#[tokio::test]
async fn sha2_only_client_fails_on_a_sha1_signed_certificate() {
    // OpenSSL 3.5 requires SHA-2 signatures; Firefox 137 does not. The
    // rustls handshake completes for both, so only the profile limit can
    // tell them apart, as SSL Labs' handshake simulation does.
    let (target, server) = sha1_signed_leaf_server(2).await;
    let simulator = ClientSimulator::new(target);
    let strict = simulator
        .simulate_client(&bundled_profile("OpenSSL 3.5"))
        .await;
    let lenient = simulator
        .simulate_client(&bundled_profile("Firefox 137"))
        .await;
    server.await.expect("server task");

    assert!(!strict.success);
    assert!(!strict.inconclusive);
    assert_eq!(
        strict.error.as_deref(),
        Some(
            "Client rejects the server certificate chain: CN=localhost is signed with sha1WithRSAEncryption, but this client requires SHA-2 signatures"
        )
    );
    assert_eq!(strict.protocol, None);
    assert_eq!(strict.cipher, None);
    assert_eq!(
        strict.certificate_type.as_deref(),
        Some("ECDSA P-256 (SHA1)")
    );
    assert!(strict.key_exchange.is_some());
    assert!(lenient.success, "simulation failed: {:?}", lenient.error);
}

#[tokio::test]
async fn unparseable_server_certificate_fails_limited_clients() {
    // rustls does not parse the certificate when verification is off, so a
    // malformed one reaches the limit check, which must report it.
    let _ = crate::utils::rustls_provider::install_default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test listener should bind");
    let port = listener.local_addr().expect("listener address").port();
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("test certificate should generate");
    let mut der = generated.cert.der().to_vec();
    der.push(0);
    // with_single_cert parses the certificate; CertifiedKey::new does not.
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(
        &rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            generated.signing_key.serialize_der(),
        )),
    )
    .expect("signing key");
    let certified = rustls::sign::CertifiedKey::new(vec![der.into()], signing_key);
    let server_config = crate::utils::rustls_provider::test_config::server_builder()
        .with_no_client_auth()
        .with_cert_resolver(std::sync::Arc::new(rustls::sign::SingleCertAndKey::from(
            certified,
        )));
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_config));
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("client connects");
        acceptor.accept(stream).await.is_ok()
    });
    let target = Target::with_ips(
        "localhost".to_string(),
        port,
        vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
    )
    .expect("loopback target");
    let result = ClientSimulator::new(target)
        .simulate_client(&bundled_profile("OpenSSL 3.5"))
        .await;
    assert!(server.await.expect("server task"));
    assert!(!result.success);
    assert!(
        result
            .error
            .as_deref()
            .is_some_and(|error| error.contains("trailing bytes")),
        "got: {:?}",
        result.error
    );
}

/// Loopback OpenSSL server that accepts only TLS 1.2
/// DHE-RSA-AES128-GCM-SHA256 with `dh`, like dh1024.badssl.com, for
/// `connections` connections.
fn dhe_only_server(dh: openssl::dh::Dh<openssl::pkey::Params>, connections: usize) -> Target {
    openssl_server(
        dh,
        "DHE-RSA-AES128-GCM-SHA256",
        openssl::ssl::SslVersion::TLS1_2,
        connections,
    )
}

/// Loopback OpenSSL server limited to `version` and `ciphers`.
fn openssl_server(
    dh: openssl::dh::Dh<openssl::pkey::Params>,
    ciphers: &str,
    version: openssl::ssl::SslVersion,
    connections: usize,
) -> Target {
    use openssl::ssl::{SslAcceptor, SslMethod};
    let key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let certificate = issued_certificate(
        "localhost",
        &key,
        ("localhost", &key),
        MessageDigest::sha256(),
    );
    let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
    acceptor.set_private_key(&key).unwrap();
    acceptor
        .set_certificate(&X509::from_der(&certificate).unwrap())
        .unwrap();
    acceptor.set_security_level(0);
    acceptor.set_tmp_dh(&dh).unwrap();
    acceptor.set_cipher_list(ciphers).unwrap();
    acceptor.set_min_proto_version(Some(version)).unwrap();
    acceptor.set_max_proto_version(Some(version)).unwrap();
    let acceptor = acceptor.build();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().take(connections).flatten() {
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            // The replay stops after ServerHelloDone; the outcome is moot.
            drop(acceptor.accept(stream));
        }
    });
    Target::with_ips(
        "localhost".to_string(),
        port,
        vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
    )
    .unwrap()
}

#[tokio::test]
async fn dhe_only_server_fails_clients_without_dhe_suites() {
    // SSL Labs: browsers that offer no DHE suite cannot connect to a
    // DHE-only server ("no cipher suite in common"); this was inconclusive.
    let target = dhe_only_server(openssl::dh::Dh::get_1024_160().unwrap(), 2);
    let result = ClientSimulator::new(target)
        .simulate_client(&bundled_profile("Chromium 137"))
        .await;
    assert!(!result.success);
    assert!(!result.inconclusive, "{:?}", result.error);
    assert!(
        result
            .error
            .as_deref()
            .is_some_and(|error| error.contains("HandshakeFailure alert")),
        "got: {:?}",
        result.error
    );
}

#[tokio::test]
async fn dhe_only_server_reports_the_dh_group_and_applies_dh_limits() {
    let target = dhe_only_server(openssl::dh::Dh::get_1024_160().unwrap(), 4);
    let simulator = ClientSimulator::new(target);

    let java = simulator
        .simulate_client(&bundled_profile("Java 8u442"))
        .await;
    assert!(java.success, "simulation failed: {:?}", java.error);
    assert_eq!(java.protocol, Some(crate::protocols::Protocol::TLS12));
    assert_eq!(
        java.cipher.as_deref(),
        Some("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256")
    );
    assert_eq!(java.key_exchange.as_deref(), Some("DH 1024"));
    assert_eq!(java.certificate_type.as_deref(), Some("RSA 2048 (SHA256)"));
    assert!(java.forward_secrecy);

    // OpenSSL 3.5 refuses DH groups below 2048 bits.
    let openssl = simulator
        .simulate_client(&bundled_profile("OpenSSL 3.5"))
        .await;
    assert!(!openssl.success);
    assert!(!openssl.inconclusive);
    assert_eq!(
        openssl.error.as_deref(),
        Some("Client rejects the server's 1024-bit DH group: below its 2048-bit minimum")
    );
    assert_eq!(openssl.key_exchange.as_deref(), Some("DH 1024"));
}

#[tokio::test]
async fn failed_replay_keeps_the_result_inconclusive() {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        // rustls attempt: refused; replay: answered with a non-TLS record.
        for reply in [
            &[0x15u8, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28][..],
            &[0x17, 0x03, 0x03, 0x00, 0x01, 0x00],
        ] {
            let (mut stream, _) = listener.accept().await.unwrap();
            crate::utils::test_support::read_tls_record(&mut stream).await;
            stream.write_all(reply).await.unwrap();
            tokio::spawn(async move {
                crate::utils::test_support::finish_reply(&mut stream).await;
            });
        }
    });
    let target = Target::with_ips(
        "localhost".to_string(),
        port,
        vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
    )
    .unwrap();
    let result = ClientSimulator::new(target)
        .simulate_client(&bundled_profile("Chromium 137"))
        .await;
    server.await.unwrap();
    assert!(!result.success);
    assert!(result.inconclusive);
    let error = result.error.unwrap();
    assert!(
        error.contains("replaying the client's captured ClientHello failed")
            && error.contains("TLS record type 23"),
        "{error}"
    );
}

#[tokio::test]
async fn tls10_profiles_are_simulated_from_their_captured_hello() {
    // IE 8 and Java 7u25 top out at TLS 1.0, which rustls cannot offer;
    // they were reported as failed with "not supported by rustls".
    let target = openssl_server(
        openssl::dh::Dh::get_2048_256().unwrap(),
        "DHE-RSA-AES128-SHA:AES128-SHA:@SECLEVEL=0",
        openssl::ssl::SslVersion::TLS1,
        2,
    );
    let simulator = ClientSimulator::new(target);

    let ie8 = simulator
        .simulate_client(&bundled_profile("IE 8 Win 7"))
        .await;
    assert!(ie8.success, "simulation failed: {:?}", ie8.error);
    assert_eq!(ie8.protocol, Some(crate::protocols::Protocol::TLS10));
    assert!(
        ie8.cipher
            .as_deref()
            .is_some_and(|cipher| cipher.contains("AES_128_CBC_SHA"))
    );

    // Java 7 cannot use DH groups larger than 1024 bits.
    let java7 = simulator
        .simulate_client(&bundled_profile("Java 7u25"))
        .await;
    assert!(!java7.success);
    assert!(!java7.inconclusive);
    assert_eq!(
        java7.error.as_deref(),
        Some("Client rejects the server's 2048-bit DH group: above its 1024-bit maximum")
    );
}

#[tokio::test]
async fn legacy_profile_without_a_capture_is_inconclusive() {
    let mut profile = bundled_profile("Java 7u25");
    profile.handshake_bytes = None;
    let target = Target::with_ips(
        "localhost".to_string(),
        9,
        vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
    )
    .unwrap();
    let result = ClientSimulator::new(target).simulate_client(&profile).await;
    assert!(!result.success);
    assert!(result.inconclusive);
    assert_eq!(
        result.error.as_deref(),
        Some(
            "Inconclusive: this client's highest protocol is TLS 1.0, which the rustls simulator cannot offer, and its captured ClientHello cannot be replayed"
        )
    );
}

fn loopback_target(port: u16) -> Target {
    Target::with_ips(
        "localhost".to_string(),
        port,
        vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
    )
    .unwrap()
}

/// A connection limiter that resets the hello past its rate: the simulation
/// waits for the pacer's pause and runs again, through rustls and through
/// a captured-hello replay alike, instead of reporting "cannot connect".
#[tokio::test]
async fn a_throttled_reset_is_simulated_again() {
    for (profile, ciphers, version) in [
        (
            "Chromium 137",
            "ECDHE-RSA-AES128-GCM-SHA256",
            openssl::ssl::SslVersion::TLS1_2,
        ),
        (
            "IE 8 Win 7",
            "AES128-SHA:@SECLEVEL=0",
            openssl::ssl::SslVersion::TLS1,
        ),
    ] {
        let upstream = openssl_server(
            openssl::dh::Dh::get_2048_256().unwrap(),
            ciphers,
            version,
            2,
        );
        let upstream = upstream.socket_addrs()[0];
        // The limiter resets the simulation's first connection, as one whose
        // burst another phase took would: a timed limiter window let the
        // simulation through unreset on a loaded test machine.
        let limiter = crate::utils::test_support::spawn_reset_proxy(upstream, &[0]).await;
        let pacer = crate::utils::test_support::fast_backend_pacer(limiter);
        let result = ClientSimulator::new(loopback_target(limiter.port()))
            .simulate_client(&bundled_profile(profile))
            .await;
        assert!(result.success, "{profile}: {:?}", result.error);
        assert_eq!(
            pacer.verdict(),
            crate::utils::backend_pacer::ResetVerdict::Throttling
        );
    }
}

/// A reset a throttling backend kept for every run is the limiter's, so
/// the client's connection is unknown; a reset the server sends itself is
/// still its refusal.
#[tokio::test]
async fn a_reset_kept_by_a_throttling_backend_is_inconclusive() {
    for profile in ["Chromium 137", "IE 8 Win 7"] {
        let (limiter, _resets) = crate::utils::test_support::spawn_reset_limiter(
            std::net::SocketAddr::from(([127, 0, 0, 1], 9)),
            0,
            std::time::Duration::from_secs(60),
        )
        .await;
        let pacer = crate::utils::test_support::fast_backend_pacer(limiter);
        pacer.set_verdict(crate::utils::backend_pacer::ResetVerdict::Throttling);
        let result = ClientSimulator::new(loopback_target(limiter.port()))
            .simulate_client(&bundled_profile(profile))
            .await;
        assert!(!result.success);
        assert!(result.inconclusive, "{profile}: {:?}", result.error);

        pacer.set_verdict(crate::utils::backend_pacer::ResetVerdict::Deterministic);
        let result = ClientSimulator::new(loopback_target(limiter.port()))
            .simulate_client(&bundled_profile(profile))
            .await;
        assert!(!result.success);
        assert!(!result.inconclusive, "{profile}: {:?}", result.error);
    }
}

/// A handshake with no answer before the timeout, or a connection that
/// cannot be opened, says nothing about the client.
#[tokio::test]
async fn transport_failures_are_inconclusive() {
    use tokio::io::AsyncReadExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut hello = [0u8; 512];
        let _ = stream.read(&mut hello).await;
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    });
    let result = ClientSimulator::new(loopback_target(port))
        .with_timeouts(
            std::time::Duration::from_secs(1),
            std::time::Duration::from_millis(100),
        )
        .simulate_client(&bundled_profile("Chromium 137"))
        .await;
    server.await.unwrap();
    assert!(result.inconclusive, "{:?}", result.error);
    let error = result.error.unwrap();
    assert!(error.contains("failed in transport (handshake"), "{error}");

    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let result = ClientSimulator::new(loopback_target(port))
        .simulate_client(&bundled_profile("Chromium 137"))
        .await;
    assert!(result.inconclusive, "{:?}", result.error);
    let error = result.error.unwrap();
    assert!(error.contains("failed in transport (connect"), "{error}");
}
