use crate::utils::network::Target;

pub(crate) fn localhost_target(port: u16) -> Target {
    crate::utils::test_support::localhost_target(port)
}

pub(crate) async fn spawn_dummy_server(max_accepts: usize) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test server should bind");
    let addr = listener.local_addr().expect("test server should have addr");
    tokio::spawn(async move {
        for _ in 0..max_accepts {
            let _ = listener.accept().await;
        }
    });
    addr
}

pub(crate) fn write_u16_at(data: &mut [u8], offset: usize, value: u16) {
    data.get_mut(offset..offset + 2)
        .expect("test fixture should contain u16 placeholder")
        .copy_from_slice(&value.to_be_bytes());
}

pub(crate) fn write_u24_at(data: &mut [u8], offset: usize, value: usize) {
    data.get_mut(offset..offset + 3)
        .expect("test fixture should contain u24 placeholder")
        .copy_from_slice(&[
            ((value >> 16) & 0xff) as u8,
            ((value >> 8) & 0xff) as u8,
            (value & 0xff) as u8,
        ]);
}

/// Cipher suites offered by a serialized single-record ClientHello.
pub(crate) fn offered_cipher_suites(hello: &[u8]) -> Vec<u16> {
    // record header (5) + handshake header (4) + version (2) + random (32)
    let session_id_len = usize::from(hello[43]);
    let start = 44 + session_id_len;
    let len = usize::from(u16::from_be_bytes([hello[start], hello[start + 1]]));
    (start + 2..start + 2 + len)
        .step_by(2)
        .map(|offset| u16::from_be_bytes([hello[offset], hello[offset + 1]]))
        .collect()
}

/// Read one TLS record (the ClientHello, or any later client record) from
/// `socket`.
pub(crate) async fn read_client_hello(socket: &mut tokio::net::TcpStream) -> Vec<u8> {
    use tokio::io::AsyncReadExt;
    let mut record = vec![0u8; 5];
    socket
        .read_exact(&mut record)
        .await
        .expect("ClientHello header should arrive");
    let len = usize::from(u16::from_be_bytes([record[3], record[4]]));
    record.resize(5 + len, 0);
    socket
        .read_exact(&mut record[5..])
        .await
        .expect("ClientHello body should arrive");
    record
}

/// A server that closes every SSL 3.0, TLS 1.0 and TLS 1.1 hello unanswered
/// (as OpenSSL 1.0.2 built with `-no_tls1 -no_tls1_1` does) and refuses every
/// TLS 1.2 hello with a handshake_failure alert.
pub(crate) async fn spawn_legacy_version_closer() -> std::net::SocketAddr {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test server should bind");
    let addr = listener.local_addr().expect("test server should have addr");
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let hello = read_client_hello(&mut socket).await;
            if hello[9..11] == [0x03, 0x03] {
                let _ = socket
                    .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
                    .await;
            }
        }
    });
    addr
}

/// TLS 1.2 ServerHello record (empty session_id, null compression)
/// selecting `suite`.
pub(crate) fn server_hello_selecting(suite: u16) -> Vec<u8> {
    let mut record = vec![
        0x16, 0x03, 0x03, 0x00, 0x2a, 0x02, 0x00, 0x00, 0x26, 0x03, 0x03,
    ];
    record.extend_from_slice(&[0x11; 32]);
    record.push(0x00);
    record.extend_from_slice(&suite.to_be_bytes());
    record.push(0x00);
    record
}

/// ServerHello selecting the first suite `client_hello` offered at the
/// version it offered, as a conforming server accepting the offer would.
pub(crate) fn server_hello_accepting(client_hello: &[u8]) -> Vec<u8> {
    let mut record = server_hello_selecting(offered_cipher_suites(client_hello)[0]);
    record[9..11].copy_from_slice(&client_hello[9..11]);
    record
}

/// A server that speaks SSL 3.0 only, as OpenSSL 1.0.2 `s_server -ssl3`
/// does: it answers every hello, whatever version it offers, with an SSL 3.0
/// ServerHello selecting the first offered suite in `accepted`, and refuses
/// a hello offering none of them with a handshake_failure alert.
pub(crate) async fn spawn_ssl3_only_server(accepted: &'static [u16]) -> std::net::SocketAddr {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test server should bind");
    let addr = listener.local_addr().expect("test server should have addr");
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            // Each connection on its own task: one closed before its hello
            // (a TCP reachability check) ends only its task, not the server.
            tokio::spawn(async move {
                let hello = read_client_hello(&mut socket).await;
                let reply = match offered_cipher_suites(&hello)
                    .into_iter()
                    .find(|suite| accepted.contains(suite))
                {
                    Some(suite) => {
                        let mut record = server_hello_selecting(suite);
                        record[1..3].copy_from_slice(&[0x03, 0x00]);
                        record[9..11].copy_from_slice(&[0x03, 0x00]);
                        record
                    }
                    None => vec![0x15, 0x03, 0x00, 0x00, 0x02, 0x02, 0x28],
                };
                let _ = socket.write_all(&reply).await;
            });
        }
    });
    addr
}

/// Accept one connection and answer its ClientHello with a TLS 1.2
/// ServerHello that carries no renegotiation_info extension, as a server without RFC 5746
/// secure renegotiation does, then close the connection.
pub(crate) async fn spawn_server_without_secure_renegotiation() -> std::net::SocketAddr {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test server should bind");
    let addr = listener.local_addr().expect("test server should have addr");
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("probe should connect");
        let hello = read_client_hello(&mut socket).await;
        // The first TLS 1.2 suite offered: this ServerHello negotiates TLS 1.2.
        let suite = offered_cipher_suites(&hello)
            .into_iter()
            .find(|suite| suite >> 8 != 0x13)
            .expect("the probe should offer a TLS 1.2 suite");
        socket
            .write_all(&server_hello_selecting(suite))
            .await
            .expect("ServerHello should be written");
    });
    addr
}

/// Extension types carried by a serialized single-record ClientHello.
pub(crate) fn offered_extension_types(hello: &[u8]) -> Vec<u16> {
    offered_extensions(hello)
        .into_iter()
        .map(|(extension_type, _)| extension_type)
        .collect()
}

/// Extensions (type and body) carried by a serialized single-record ClientHello.
pub(crate) fn offered_extensions(hello: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let session_id_len = usize::from(hello[43]);
    let cipher_start = 44 + session_id_len;
    let cipher_len = usize::from(u16::from_be_bytes([
        hello[cipher_start],
        hello[cipher_start + 1],
    ]));
    let compression_start = cipher_start + 2 + cipher_len;
    let mut offset = compression_start + 1 + usize::from(hello[compression_start]);
    if offset + 2 > hello.len() {
        return Vec::new();
    }
    let extensions_end =
        offset + 2 + usize::from(u16::from_be_bytes([hello[offset], hello[offset + 1]]));
    offset += 2;
    let mut extensions = Vec::new();
    while offset + 4 <= extensions_end {
        let extension_type = u16::from_be_bytes([hello[offset], hello[offset + 1]]);
        let len = usize::from(u16::from_be_bytes([hello[offset + 2], hello[offset + 3]]));
        extensions.push((extension_type, hello[offset + 4..offset + 4 + len].to_vec()));
        offset += 4 + len;
    }
    extensions
}

/// SNI `host_name` carried by a serialized single-record ClientHello, if any.
pub(crate) fn client_hello_sni(hello: &[u8]) -> Option<String> {
    offered_extensions(hello)
        .into_iter()
        .find(|(extension_type, _)| *extension_type == 0x0000)
        .map(|(_, body)| {
            // server_name_list length (2) | name_type (1) | host_name length (2) | host_name
            let len = usize::from(u16::from_be_bytes([body[3], body[4]]));
            String::from_utf8(body[5..5 + len].to_vec()).expect("SNI should be ASCII")
        })
}

/// Listen on loopback, accept one connection, and report the SNI its first
/// TLS record (the ClientHello) carried. The connection is then closed, so the
/// prober sees a transport failure and any later connection is refused.
pub(crate) async fn spawn_sni_capture() -> (
    std::net::SocketAddr,
    tokio::task::JoinHandle<Option<String>>,
) {
    use tokio::io::AsyncReadExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("SNI capture listener should bind");
    let addr = listener.local_addr().expect("listener should have addr");
    let handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("prober should connect");
        let mut header = [0u8; 5];
        socket
            .read_exact(&mut header)
            .await
            .expect("prober should send a TLS record header");
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let mut record = header.to_vec();
        record.resize(5 + len, 0);
        socket
            .read_exact(&mut record[5..])
            .await
            .expect("prober should send a full ClientHello record");
        client_hello_sni(&record)
    });
    (addr, handle)
}

/// A `localhost` target for a capture listener: the SNI a prober sends to it
/// is `localhost` unless an override is threaded through.
pub(crate) fn sni_capture_target(addr: std::net::SocketAddr) -> Target {
    Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()]).unwrap()
}

/// Like [`spawn_sni_capture`], but speak SMTP first: the ClientHello is only
/// captured if the prober negotiated STARTTLS (EHLO, STARTTLS) before it.
/// Yields `None` when the prober skipped STARTTLS and sent TLS bytes directly.
pub(crate) async fn spawn_smtp_starttls_sni_capture() -> (
    std::net::SocketAddr,
    tokio::task::JoinHandle<Option<String>>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("SMTP capture listener should bind");
    let addr = listener.local_addr().expect("listener should have addr");
    let handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("prober should connect");
        socket.write_all(b"220 ready\r\n").await.unwrap();
        let mut line = [0u8; 512];
        let n = socket.read(&mut line).await.unwrap();
        if !line[..n].starts_with(b"EHLO") {
            return None;
        }
        socket
            .write_all(b"250-localhost\r\n250 STARTTLS\r\n")
            .await
            .unwrap();
        let n = socket.read(&mut line).await.unwrap();
        assert!(line[..n].starts_with(b"STARTTLS"), "expected STARTTLS");
        socket.write_all(b"220 go ahead\r\n").await.unwrap();
        let mut header = [0u8; 5];
        socket.read_exact(&mut header).await.unwrap();
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let mut record = header.to_vec();
        record.resize(5 + len, 0);
        socket.read_exact(&mut record[5..]).await.unwrap();
        client_hello_sni(&record)
    });
    (addr, handle)
}

/// TLS 1.2 OpenSSL acceptor with a fresh self-signed P-256 certificate.
pub(crate) fn tls12_acceptor(issue_tickets: bool) -> openssl::ssl::SslAcceptor {
    use openssl::ssl::{SslAcceptor, SslMethod, SslOptions, SslVersion};

    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    set_self_signed_p256_identity(&mut acceptor);
    acceptor
        .set_max_proto_version(Some(SslVersion::TLS1_2))
        .unwrap();
    if !issue_tickets {
        acceptor.set_options(SslOptions::NO_TICKET);
    }
    acceptor.build()
}

/// OpenSSL acceptor limited to `max_version` and `cipher_list`, with legacy
/// suites allowed (security level 0) and a fresh self-signed P-256 certificate.
pub(crate) fn legacy_cipher_acceptor(
    max_version: openssl::ssl::SslVersion,
    cipher_list: &str,
) -> openssl::ssl::SslAcceptor {
    legacy_cipher_acceptor_builder(max_version, cipher_list).build()
}

/// The builder behind [`legacy_cipher_acceptor`], for tests that add server
/// settings (ALPN, tickets) before building it.
pub(crate) fn legacy_cipher_acceptor_builder(
    max_version: openssl::ssl::SslVersion,
    cipher_list: &str,
) -> openssl::ssl::SslAcceptorBuilder {
    use openssl::ssl::{SslAcceptor, SslMethod, SslOptions, SslVersion};

    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    set_self_signed_p256_identity(&mut acceptor);
    acceptor.set_security_level(0);
    acceptor.clear_options(SslOptions::NO_TLSV1 | SslOptions::NO_TLSV1_1);
    acceptor
        .set_min_proto_version(Some(SslVersion::TLS1))
        .unwrap();
    acceptor.set_max_proto_version(Some(max_version)).unwrap();
    acceptor.set_cipher_list(cipher_list).unwrap();
    acceptor
}

/// A TLS 1.3-only server whose only key exchange group is ML-KEM-768
/// (OpenSSL `s_server -groups MLKEM768 -tls1_3`).
pub(crate) fn ml_kem_768_only_acceptor() -> openssl::ssl::SslAcceptor {
    use openssl::ssl::SslVersion;

    let mut acceptor = legacy_cipher_acceptor_builder(SslVersion::TLS1_3, "ALL");
    acceptor
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    acceptor.set_groups_list("MLKEM768").unwrap();
    acceptor.build()
}

fn set_self_signed_p256_identity(acceptor: &mut openssl::ssl::SslAcceptorBuilder) {
    use openssl::asn1::Asn1Time;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::PKey;
    use openssl::x509::{X509Builder, X509NameBuilder};

    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "localhost").unwrap();
    let name = name.build();
    let mut cert = X509Builder::new().unwrap();
    cert.set_version(2).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    acceptor.set_private_key(&key).unwrap();
    acceptor.set_certificate(&cert.build()).unwrap();
}
