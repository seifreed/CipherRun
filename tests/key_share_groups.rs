//! `ClientHelloBuilder::add_key_share` sends a key share that a validating
//! TLS 1.3 server accepts for every group it can generate: a local OpenSSL
//! server restricted to that one group answers with a ServerHello, not an
//! illegal_parameter alert or a HelloRetryRequest.

use cipherrun::protocols::Protocol;
use cipherrun::protocols::handshake::ClientHelloBuilder;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// SHA-256 of "HelloRetryRequest" (RFC 8446 §4.1.3).
const HRR_RANDOM: [u8; 4] = [0xcf, 0x21, 0xad, 0x74];

/// TLS 1.3 server accepting only `groups` (OpenSSL syntax).
fn server(groups: &str) -> SocketAddr {
    use openssl::ssl::{SslAcceptor, SslMethod, SslVersion};
    let key = openssl::pkey::PKey::generate_ed25519().unwrap();
    let mut name = openssl::x509::X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "ks.example.test").unwrap();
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
    let mut acceptor = SslAcceptor::mozilla_modern_v5(SslMethod::tls()).unwrap();
    acceptor.set_private_key(&key).unwrap();
    acceptor.set_certificate(&cert.build()).unwrap();
    acceptor
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    acceptor.set_groups_list(groups).unwrap();
    let acceptor = acceptor.build();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        if let Some(Ok(stream)) = listener.incoming().next() {
            // The client stops after the ServerHello.
            assert!(acceptor.accept(stream).is_err());
        }
    });
    addr
}

fn hello(group: u16, share: Option<Vec<u8>>) -> Vec<u8> {
    let mut builder = ClientHelloBuilder::new(Protocol::TLS13);
    builder.add_cipher(0x1301);
    builder.add_supported_groups(&[group]).unwrap();
    builder.add_signature_algorithms(&[(0x08, 0x07)]).unwrap();
    builder.add_supported_versions(&[0x0304]).unwrap();
    match share {
        Some(share) => builder.add_key_shares(&[(group, share)]).unwrap(),
        None => builder.add_key_share(group).unwrap(),
    };
    builder.build().unwrap()
}

/// First record of the server's answer: (content type, first body bytes).
fn answer(groups: &str, client_hello: &[u8]) -> (u8, Vec<u8>) {
    let mut stream = TcpStream::connect(server(groups)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(client_hello).unwrap();
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).unwrap();
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).unwrap();
    (header[0], body)
}

#[test]
fn every_generated_key_share_is_accepted_by_a_server_restricted_to_its_group() {
    for (group, openssl_name) in [
        (0x0017, "P-256"),
        (0x0018, "P-384"),
        (0x0019, "P-521"),
        (0x001d, "X25519"),
        (0x001e, "X448"),
        (0x0200, "MLKEM512"),
        (0x0201, "MLKEM768"),
        (0x0202, "MLKEM1024"),
        (0x11eb, "SecP256r1MLKEM768"),
        (0x11ec, "X25519MLKEM768"),
        (0x11ed, "SecP384r1MLKEM1024"),
    ] {
        let (content_type, body) = answer(openssl_name, &hello(group, None));
        assert_eq!(
            content_type, 22,
            "{openssl_name}: handshake, not alert {body:02x?}"
        );
        assert_eq!(body[0], 2, "{openssl_name}: ServerHello");
        assert_ne!(
            body[6..10],
            HRR_RANDOM,
            "{openssl_name}: not a HelloRetryRequest"
        );
    }
}

#[test]
fn a_random_p256_share_is_rejected_so_placeholders_would_read_as_unsupported() {
    let (content_type, body) = answer("P-256", &hello(0x0017, Some(vec![0x42; 65])));
    assert_eq!(content_type, 21, "alert expected, got {body:02x?}");
    assert_eq!(body[1], 47, "illegal_parameter");
}
