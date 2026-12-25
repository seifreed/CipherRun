use super::*;
use crate::constants::CONTENT_TYPE_APPLICATION_DATA;
use crate::vulnerabilities::poodle::cbc_suites::{CBC_SUITES, CbcFamily, offerable};
use crate::vulnerabilities::poodle::test_servers::{
    AfterHandshake, RsaServer, rsa_identity, spawn_server,
};
use crate::vulnerabilities::test_support::legacy_cipher_acceptor;
use openssl::ssl::{SslAcceptor, SslVersion};
use std::net::{SocketAddr, TcpListener};
use std::time::Duration;

fn connect(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
}

fn every_suite(protocol: CbcProtocol) -> Vec<&'static CbcSuite> {
    offerable(protocol, |_| true)
}

fn suite(name: &str) -> &'static CbcSuite {
    CBC_SUITES.iter().find(|suite| suite.name == name).unwrap()
}

/// Handshake with `acceptor` and check the session keys by sending a
/// well-formed application_data record the server must accept.
fn handshake_and_send(acceptor: SslAcceptor, protocol: CbcProtocol, expected: &str) {
    let (addr, received) = spawn_server(acceptor, 1, AfterHandshake::ReadThenClose);
    let mut stream = connect(addr);
    let mut keys = establish(
        &mut stream,
        Some("localhost"),
        protocol,
        &every_suite(protocol),
    )
    .unwrap()
    .unwrap();
    assert_eq!(keys.suite.name, expected);
    assert_eq!(keys.protocol, protocol);
    let request = b"GET / HTTP/1.1\r\n\r\n";
    let plaintext = keys
        .protect(1, CONTENT_TYPE_APPLICATION_DATA, request)
        .unwrap();
    stream
        .write_all(&keys.encrypt_record(&plaintext).unwrap())
        .unwrap();
    // A second record checks the TLS 1.0 CBC chain across records.
    let plaintext = keys
        .protect(2, CONTENT_TYPE_APPLICATION_DATA, b"second")
        .unwrap();
    stream
        .write_all(&keys.encrypt_record(&plaintext).unwrap())
        .unwrap();
    let mut data = Vec::new();
    while data.len() < request.len() + 6 {
        data.extend(received.recv_timeout(Duration::from_secs(5)).unwrap());
    }
    assert_eq!(
        data, b"GET / HTTP/1.1\r\n\r\nsecond",
        "{expected} {protocol:?}"
    );
}

#[test]
fn handshakes_with_every_key_exchange_and_protocol() {
    for (version, protocol) in [
        (SslVersion::TLS1_2, CbcProtocol::Tls12),
        (SslVersion::TLS1_1, CbcProtocol::Tls11),
        (SslVersion::TLS1, CbcProtocol::Tls10),
    ] {
        handshake_and_send(
            RsaServer::new(version, "AES256-SHA").acceptor(),
            protocol,
            "TLS_RSA_WITH_AES_256_CBC_SHA",
        );
        handshake_and_send(
            RsaServer::new(version, "DHE-RSA-AES128-SHA").acceptor(),
            protocol,
            "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
        );
        handshake_and_send(
            legacy_cipher_acceptor(version, "ECDHE-ECDSA-AES128-SHA"),
            protocol,
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        );
    }
    for (groups, cipher, expected) in [
        (
            "P-256",
            "ECDHE-RSA-AES128-SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        ),
        (
            "P-384",
            "ECDHE-RSA-AES256-SHA384",
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
        ),
        ("X25519", "AES128-SHA256", "TLS_RSA_WITH_AES_128_CBC_SHA256"),
    ] {
        let server = RsaServer {
            groups,
            ..RsaServer::new(SslVersion::TLS1_2, cipher)
        };
        handshake_and_send(server.acceptor(), CbcProtocol::Tls12, expected);
    }
}

/// Camellia suites, encrypted by the Rust record layer, against an OpenSSL
/// server: a library without Camellia (the vendored build) cannot serve them,
/// so the check runs where the linked OpenSSL has it (Linux distributions,
/// Homebrew); the cipher itself is checked by known-answer tests.
#[test]
fn handshakes_with_camellia_suites() {
    if openssl::symm::Cipher::from_nid(openssl::nid::Nid::CAMELLIA_128_CBC).is_none() {
        return;
    }
    for (version, protocol, cipher, expected) in [
        (
            SslVersion::TLS1,
            CbcProtocol::Tls10,
            "CAMELLIA128-SHA",
            "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
        ),
        (
            SslVersion::TLS1_1,
            CbcProtocol::Tls11,
            "DHE-RSA-CAMELLIA256-SHA",
            "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA",
        ),
        (
            SslVersion::TLS1_2,
            CbcProtocol::Tls12,
            "ECDHE-RSA-CAMELLIA256-SHA384",
            "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384",
        ),
        (
            SslVersion::TLS1_2,
            CbcProtocol::Tls12,
            "CAMELLIA128-SHA256",
            "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256",
        ),
    ] {
        handshake_and_send(
            RsaServer::new(version, cipher).acceptor(),
            protocol,
            expected,
        );
    }
}

#[test]
fn handshakes_without_extended_master_secret_and_with_a_certificate_request() {
    let server = RsaServer {
        extended_master_secret: false,
        ..RsaServer::new(SslVersion::TLS1_2, "ECDHE-RSA-AES128-SHA")
    };
    handshake_and_send(
        server.acceptor(),
        CbcProtocol::Tls12,
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    );
    let server = RsaServer {
        extended_master_secret: false,
        ..RsaServer::new(SslVersion::TLS1, "AES128-SHA")
    };
    handshake_and_send(
        server.acceptor(),
        CbcProtocol::Tls10,
        "TLS_RSA_WITH_AES_128_CBC_SHA",
    );
    let server = RsaServer {
        request_certificate: true,
        ..RsaServer::new(SslVersion::TLS1_2, "AES128-SHA")
    };
    handshake_and_send(
        server.acceptor(),
        CbcProtocol::Tls12,
        "TLS_RSA_WITH_AES_128_CBC_SHA",
    );
}

#[test]
fn negotiate_reports_the_suite_the_server_picks() {
    let (addr, _) = spawn_server(
        RsaServer::new(SslVersion::TLS1_1, "AES128-SHA").acceptor(),
        2,
        AfterHandshake::ReadThenClose,
    );
    let picked = negotiate(
        &mut connect(addr),
        None,
        CbcProtocol::Tls11,
        &every_suite(CbcProtocol::Tls11),
    )
    .unwrap();
    assert_eq!(picked, Some(suite("TLS_RSA_WITH_AES_128_CBC_SHA")));
    // Offered only suites it lacks, the server refuses with an alert.
    let refused = negotiate(
        &mut connect(addr),
        None,
        CbcProtocol::Tls11,
        &[suite("TLS_RSA_WITH_AES_256_CBC_SHA")],
    )
    .unwrap();
    assert_eq!(refused, None);
}

/// A scripted server: reads the ClientHello, writes `reply`, then reads the
/// client's next flight (if `then` is set) and writes `then`.
fn scripted(reply: Vec<u8>, then: Option<Vec<u8>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut hello = [0u8; 4096];
        let _ = socket.read(&mut hello);
        let _ = socket.write_all(&reply);
        if let Some(then) = then {
            let mut flight = [0u8; 4096];
            let _ = socket.read(&mut flight);
            let _ = socket.write_all(&then);
        }
        std::thread::sleep(Duration::from_millis(300));
    });
    addr
}

fn server_hello_body(version: [u8; 2], cipher: u16, extensions: Option<&[u8]>) -> Vec<u8> {
    let mut body = version.to_vec();
    body.extend([7u8; 32]);
    body.push(0);
    body.extend(cipher.to_be_bytes());
    body.push(0);
    if let Some(extensions) = extensions {
        body.extend(vector16(extensions));
    }
    body
}

fn handshake_record(messages: &[Vec<u8>]) -> Vec<u8> {
    record(
        CONTENT_TYPE_HANDSHAKE,
        CbcProtocol::Tls12,
        &messages.concat(),
    )
}

fn server_hello(cipher: u16) -> Vec<u8> {
    handshake_message(
        HANDSHAKE_TYPE_SERVER_HELLO,
        &server_hello_body([3, 3], cipher, None),
    )
}

fn certificate_message() -> Vec<u8> {
    let der = rsa_identity().1.to_der().unwrap();
    let list = [&(der.len() as u32).to_be_bytes()[1..], &der[..]].concat();
    let body = [&(list.len() as u32).to_be_bytes()[1..], &list[..]].concat();
    handshake_message(HANDSHAKE_TYPE_CERTIFICATE, &body)
}

fn done() -> Vec<u8> {
    handshake_message(HANDSHAKE_TYPE_SERVER_HELLO_DONE, &[])
}

fn establish_with(addr: SocketAddr, offered: &[&'static CbcSuite]) -> Result<Option<SessionKeys>> {
    establish(&mut connect(addr), None, CbcProtocol::Tls12, offered)
}

fn error_of(outcome: Result<Option<SessionKeys>>) -> String {
    outcome.unwrap_err().to_string()
}

#[test]
fn a_warning_alert_before_the_server_hello_does_not_end_the_handshake() {
    // Regression: a warning unrecognized_name alert ahead of the ServerHello
    // (`openssl s_server -servername other`) was read as a refusal, so the
    // CBC padding-oracle probes (POODLE TLS, Zombie POODLE, GOLDENDOODLE,
    // CVE-2016-2107) found no CBC suite to test.
    let mut reply = vec![CONTENT_TYPE_ALERT, 3, 3, 0, 2, 1, 112];
    reply.extend(handshake_record(&[server_hello(0x002f)]));
    let picked = negotiate(
        &mut connect(scripted(reply, None)),
        None,
        CbcProtocol::Tls12,
        &[suite("TLS_RSA_WITH_AES_128_CBC_SHA")],
    )
    .unwrap();
    assert_eq!(picked, Some(suite("TLS_RSA_WITH_AES_128_CBC_SHA")));
}

#[test]
fn a_server_that_does_not_answer_in_time_is_a_timeout() {
    // Regression: the socket's read timeout surfaced as "I/O error: Resource
    // temporarily unavailable (os error 35)" in the CBC family discovery
    // details, which does not say the server never answered. A reset stays
    // an I/O error.
    let mut stream = connect(scripted(Vec::new(), None));
    stream
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let error = negotiate(
        &mut stream,
        None,
        CbcProtocol::Tls12,
        &[suite("TLS_RSA_WITH_AES_128_CBC_SHA")],
    )
    .unwrap_err();
    assert!(
        matches!(
            error,
            crate::TlsError::Timeout {
                duration: Some(duration)
            } if duration == Duration::from_millis(50)
        ),
        "{error}"
    );
    let reset = read_error(std::io::ErrorKind::ConnectionReset.into(), None);
    assert!(matches!(reset, crate::TlsError::IoError { .. }), "{reset}");
}

#[test]
fn refusals_end_the_handshake_without_an_error() {
    let rsa = [suite("TLS_RSA_WITH_AES_128_CBC_SHA")];
    // An alert, a clean close and another protocol version are refusals.
    let alert = vec![CONTENT_TYPE_ALERT, 3, 3, 0, 2, 2, 40];
    assert!(
        establish_with(scripted(alert, None), &rsa)
            .unwrap()
            .is_none()
    );
    assert!(
        establish_with(scripted(Vec::new(), None), &rsa)
            .unwrap()
            .is_none()
    );
    let tls11 = handshake_record(&[handshake_message(
        HANDSHAKE_TYPE_SERVER_HELLO,
        &server_hello_body([3, 2], 0x002f, Some(&[0xff, 0x01, 0, 1, 0])),
    )]);
    assert!(
        establish_with(scripted(tls11, None), &rsa)
            .unwrap()
            .is_none()
    );
}

#[test]
fn malformed_server_flights_are_errors() {
    let rsa = [suite("TLS_RSA_WITH_AES_128_CBC_SHA")];
    let ecdhe = [suite("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA")];
    let dhe = [suite("TLS_DHE_RSA_WITH_AES_128_CBC_SHA")];
    let cases: Vec<(Vec<u8>, &[&'static CbcSuite], &str)> = vec![
        // A Certificate where the ServerHello belongs.
        (handshake_record(&[done()]), &rsa, "malformed ServerHello"),
        // A truncated ServerHello.
        (
            handshake_record(&[handshake_message(HANDSHAKE_TYPE_SERVER_HELLO, &[3, 3])]),
            &rsa,
            "malformed ServerHello",
        ),
        (
            handshake_record(&[server_hello(0x0035)]),
            &rsa,
            "suite 0x0035, which was not offered",
        ),
        // Application data inside the handshake.
        (
            record(CONTENT_TYPE_APPLICATION_DATA, CbcProtocol::Tls12, &[0; 8]),
            &rsa,
            "malformed server handshake flight",
        ),
        // The server stops after ServerHello.
        (handshake_record(&[server_hello(0x002f)]), &rsa, "aborted"),
        (
            handshake_record(&[server_hello(0x002f), done()]),
            &rsa,
            "malformed Certificate",
        ),
        (
            handshake_record(&[server_hello(0xc013), done()]),
            &ecdhe,
            "malformed ServerKeyExchange",
        ),
        (
            handshake_record(&[server_hello(0x0033), done()]),
            &dhe,
            "malformed ServerKeyExchange",
        ),
        (
            handshake_record(&[
                server_hello(0xc013),
                handshake_message(HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE, &[1, 0, 23]),
                done(),
            ]),
            &ecdhe,
            "malformed ECDHE ServerKeyExchange",
        ),
        (
            handshake_record(&[
                server_hello(0xc013),
                handshake_message(HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE, &[3, 0, 25, 1, 4]),
                done(),
            ]),
            &ecdhe,
            "ECDHE group 0x0019, which was not offered",
        ),
        (
            handshake_record(&[
                server_hello(0x0033),
                handshake_message(HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE, &[0, 1, 23]),
                done(),
            ]),
            &dhe,
            "malformed DHE ServerKeyExchange",
        ),
    ];
    for (reply, offered, expected) in cases {
        let error = error_of(establish_with(scripted(reply, None), offered));
        assert!(error.contains(expected), "{expected}: {error}");
    }
    // A handshake message longer than the flight bound.
    let mut oversized = vec![HANDSHAKE_TYPE_CERTIFICATE, 0xff, 0xff, 0xff];
    oversized.resize(16_000, 0);
    let mut flight = Vec::new();
    for _ in 0..20 {
        flight.extend(handshake_record(&[oversized.clone()]));
        oversized = vec![0; 16_000];
    }
    let error = error_of(establish_with(scripted(flight, None), &rsa));
    assert!(
        error.contains("malformed server handshake flight"),
        "{error}"
    );
}

/// After the client's Finished: a NewSessionTicket is skipped, and a server
/// Finished that does not decrypt, an alert, or a close are errors.
#[test]
fn server_reactions_to_the_client_finished() {
    let rsa = [suite("TLS_RSA_WITH_AES_128_CBC_SHA")];
    // An unrequested CertificateStatus in the flight is skipped.
    let flight = handshake_record(&[
        server_hello(0x002f),
        certificate_message(),
        handshake_message(22, &[1, 0, 0, 0]),
        done(),
    ]);
    let ticket = handshake_record(&[handshake_message(4, &[0; 6])]);
    let ccs = record(CONTENT_TYPE_CHANGE_CIPHER_SPEC, CbcProtocol::Tls12, &[1]);
    let garbage = handshake_record(&[vec![0u8; 44]]);
    let alert = record(CONTENT_TYPE_ALERT, CbcProtocol::Tls12, &[2, 51]);
    let cases = [
        (
            [ticket.clone(), ccs.clone(), garbage].concat(),
            "did not decrypt",
        ),
        (alert, "rejected the client Finished (alert Some(51))"),
        (Vec::new(), "aborted"),
    ];
    for (then, expected) in cases {
        let error = error_of(establish_with(scripted(flight.clone(), Some(then)), &rsa));
        assert!(error.contains(expected), "{expected}: {error}");
    }
}

#[test]
fn reader_rejects_truncated_vectors() {
    let mut reader = Reader::new(&[0, 0, 5, 1], "test vector");
    let error = reader.vec24().unwrap_err().to_string();
    assert!(error.contains("malformed test vector"), "{error}");
    assert!(Reader::new(&[], "u8").u8().is_err());
    assert_eq!(Reader::new(&[1, 9], "vec8").vec8().unwrap(), &[9]);
}

#[test]
fn transcript_hash_lengths() {
    assert_eq!(transcript_hash(None, b"t").unwrap().len(), 36);
    assert_eq!(
        transcript_hash(Some(MessageDigest::sha384()), b"t")
            .unwrap()
            .len(),
        48
    );
}

#[test]
fn families_of_negotiated_suites() {
    let family = CbcFamily::of(CbcProtocol::Tls10, suite("TLS_RSA_WITH_3DES_EDE_CBC_SHA"));
    assert_eq!(family.to_string(), "TLS 1.0 3DES-CBC/SHA-1");
}

/// A DHE shared secret with a leading zero byte is used without it
/// (RFC 5246 §8.1.2); it used to come out shifted left by a byte, so about
/// one DHE handshake in 256 failed with bad_record_mac.
#[test]
fn dhe_premaster_strips_leading_zero_bytes() {
    let dh = openssl::dh::Dh::get_2048_256().unwrap();
    let p = dh.prime_p();
    let one = openssl::bn::BigNum::from_u32(1).unwrap();
    // Private key 1 makes Z = Ys: 2^2000 + 5 has 251 significant bytes,
    // five fewer than p.
    let mut server_public = openssl::bn::BigNum::new().unwrap();
    server_public.set_bit(2000).unwrap();
    server_public.add_word(5).unwrap();
    let premaster = dh_premaster(p, &one, &server_public).unwrap();
    assert_eq!(premaster.len(), 251);
    assert_eq!(premaster, server_public.to_vec());
}

#[test]
fn dhe_premaster_rejects_degenerate_server_values() {
    let dh = openssl::dh::Dh::get_2048_256().unwrap();
    let p = dh.prime_p();
    let one = openssl::bn::BigNum::from_u32(1).unwrap();
    let mut p_minus_one = p.to_owned().unwrap();
    p_minus_one.sub_word(1).unwrap();
    for value in [one.to_owned().unwrap(), p_minus_one] {
        let error = dh_premaster(p, &one, &value).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("DHE ServerKeyExchange public value"),
            "{error}"
        );
    }
}
