use cipherrun::utils::network::Target;
use cipherrun::vulnerabilities::ticketbleed::{TicketbleedTestResult, TicketbleedTester};
use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::ssl::{SslAcceptor, SslMethod, SslVersion};
use openssl::x509::{X509Builder, X509NameBuilder};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr};

/// A real OpenSSL TLS 1.2 server that issues session tickets.
fn ticket_issuing_acceptor() -> SslAcceptor {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256 group");
    let key = PKey::from_ec_key(EcKey::generate(&group).expect("EC key")).expect("private key");
    let mut name = X509NameBuilder::new().expect("name builder");
    name.append_entry_by_text("CN", "localhost")
        .expect("common name");
    let name = name.build();
    let mut cert = X509Builder::new().expect("certificate builder");
    cert.set_version(2).expect("version");
    cert.set_subject_name(&name).expect("subject");
    cert.set_issuer_name(&name).expect("issuer");
    cert.set_pubkey(&key).expect("public key");
    cert.set_not_before(&Asn1Time::days_from_now(0).expect("not before"))
        .expect("set not before");
    cert.set_not_after(&Asn1Time::days_from_now(1).expect("not after"))
        .expect("set not after");
    cert.sign(&key, MessageDigest::sha256()).expect("self-sign");

    let mut acceptor =
        SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).expect("acceptor builder");
    acceptor.set_private_key(&key).expect("acceptor key");
    acceptor
        .set_certificate(&cert.build())
        .expect("acceptor certificate");
    acceptor
        .set_max_proto_version(Some(SslVersion::TLS1_2))
        .expect("TLS 1.2 ceiling");
    acceptor.build()
}

/// Offset of the Session ID length byte in a TLS ClientHello record:
/// record header (5) + handshake header (4) + version (2) + random (32).
const SESSION_ID_LEN_OFFSET: usize = 43;

/// ServerHello record echoing `session_id`.
fn server_hello_record(session_id: &[u8]) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x42; 32]);
    body.push(u8::try_from(session_id.len()).expect("session id fits a byte"));
    body.extend_from_slice(session_id);
    body.extend_from_slice(&[0xc0, 0x2f, 0x00]);
    let body_len = u32::try_from(body.len())
        .expect("body length")
        .to_be_bytes();
    let mut message = vec![0x02, body_len[1], body_len[2], body_len[3]];
    message.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x03];
    record.extend_from_slice(
        &u16::try_from(message.len())
            .expect("record length")
            .to_be_bytes(),
    );
    record.extend_from_slice(&message);
    record
}

/// Session ID and `session_ticket` extension length of a ClientHello record.
fn session_id_and_ticket_len(client_hello: &[u8]) -> (Vec<u8>, usize) {
    let mut offset = SESSION_ID_LEN_OFFSET;
    let session_id_len = usize::from(client_hello[offset]);
    let session_id = client_hello[offset + 1..offset + 1 + session_id_len].to_vec();
    offset += 1 + session_id_len;
    let suites_len = usize::from(u16::from_be_bytes([
        client_hello[offset],
        client_hello[offset + 1],
    ]));
    offset += 2 + suites_len;
    offset += 1 + usize::from(client_hello[offset]);
    let extensions_end = offset
        + 2
        + usize::from(u16::from_be_bytes([
            client_hello[offset],
            client_hello[offset + 1],
        ]));
    offset += 2;
    while offset + 4 <= extensions_end {
        let kind = u16::from_be_bytes([client_hello[offset], client_hello[offset + 1]]);
        let len = usize::from(u16::from_be_bytes([
            client_hello[offset + 2],
            client_hello[offset + 3],
        ]));
        if kind == 0x0023 {
            return (session_id, len);
        }
        offset += 4 + len;
    }
    panic!("resumption ClientHello carries no session_ticket extension");
}

/// Runs the public production probe against a server whose first connection
/// is a real TLS 1.2 handshake issuing a ticket, and whose second connection
/// answers the resumption ClientHello with a ServerHello echoing the client's
/// Session ID followed by `leaked` extra bytes.
async fn probe_ticket_server(leaked: usize) -> (TicketbleedTestResult, Vec<u8>, usize) {
    let acceptor = ticket_issuing_acceptor();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("test listener should bind");
    let port = listener.local_addr().expect("listener address").port();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("full handshake should connect");
        let mut tls = acceptor
            .accept(stream)
            .expect("full TLS 1.2 handshake should complete");
        tls.shutdown().expect("TLS close_notify should send");

        let (mut stream, _) = listener.accept().expect("resumption should connect");
        let mut client_hello = vec![0; 4096];
        let length = stream
            .read(&mut client_hello)
            .expect("resumption ClientHello should arrive");
        client_hello.truncate(length);
        let (session_id, ticket_len) = session_id_and_ticket_len(&client_hello);
        let mut echoed = session_id.clone();
        echoed.extend(std::iter::repeat_n(0x77, leaked));
        stream
            .write_all(&server_hello_record(&echoed))
            .expect("ServerHello should send");
        (session_id, ticket_len)
    });

    let target = Target::with_ips(
        "localhost".to_string(),
        port,
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    )
    .expect("loopback target should be valid");
    let result = TicketbleedTester::new(target)
        .test()
        .await
        .expect("probe should complete against the loopback server");
    let (session_id, ticket_len) = server.join().expect("test server should complete");
    (result, session_id, ticket_len)
}

#[tokio::test]
async fn public_probe_resumes_a_real_ticket_with_a_marker_session_id() {
    let (result, session_id, ticket_len) = probe_ticket_server(0).await;

    // The resumption presents the ticket the full handshake issued and a
    // 16-byte marker Session ID, which an F5 BIG-IP pads to 32 bytes.
    assert!(
        ticket_len > 0,
        "session_ticket extension must carry the ticket"
    );
    assert_eq!(session_id.len(), 16);
    assert!(!result.vulnerable, "{result:?}");
    assert!(!result.inconclusive, "{result:?}");
}

#[tokio::test]
async fn public_probe_flags_a_session_id_echo_longer_than_the_marker() {
    let (result, session_id, ticket_len) = probe_ticket_server(16).await;

    assert!(ticket_len > 0);
    assert_eq!(session_id.len(), 16);
    assert!(result.vulnerable, "{result:?}");
    assert!(!result.inconclusive, "{result:?}");
}
