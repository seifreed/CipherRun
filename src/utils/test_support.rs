use super::network::Target;
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use std::net::IpAddr;

pub(crate) async fn spawn_local_dns_resolver(
    answer: Option<[u8; 4]>,
    response_code: u8,
) -> (TokioResolver, tokio::task::JoinHandle<()>) {
    let (address, server) = spawn_local_dns_server(answer, response_code).await;
    let mut connection = ConnectionConfig::udp();
    connection.port = address.port();
    let name_server = NameServerConfig::new(address.ip(), true, vec![connection]);
    let config = ResolverConfig::from_parts(None, Vec::new(), vec![name_server]);
    let resolver = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
        .build()
        .expect("local DNS resolver should build");
    (resolver, server)
}

/// Loopback DNS server answering A queries with `answer` (AAAA with a fixed
/// public address) and every query with `response_code`.
pub(crate) async fn spawn_local_dns_server(
    answer: Option<[u8; 4]>,
    response_code: u8,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("local DNS socket should bind");
    let address = socket
        .local_addr()
        .expect("local DNS socket should have an address");
    let server = tokio::spawn(async move {
        let mut packet = vec![0; 1232];
        while let Ok((size, peer)) = socket.recv_from(&mut packet).await {
            if size < 17 {
                continue;
            }
            let mut response = packet[..size].to_vec();
            response[2] |= 0x80; // DNS response
            response[3] = (response[3] & 0xf0) | 0x80 | (response_code & 0x0f); // RA and rcode

            let mut question_end = 12;
            while question_end < size && response[question_end] != 0 {
                question_end += usize::from(response[question_end]) + 1;
            }
            if question_end + 4 >= size {
                continue;
            }
            let qtype =
                u16::from_be_bytes([response[question_end + 1], response[question_end + 2]]);
            response.truncate(question_end + 5); // discard request-side EDNS records
            response[8..12].fill(0); // no authority or additional records in this fixture
            let include_address_answer =
                response_code == 0 && matches!(qtype, 1 | 28) && answer.is_some();
            response[6..8].copy_from_slice(&u16::from(include_address_answer).to_be_bytes());
            if include_address_answer {
                let record_type = if qtype == 1 { 1u16 } else { 28u16 };
                let address_length = if qtype == 1 { 4u16 } else { 16u16 };
                response.extend_from_slice(&[0xc0, 0x0c]); // compressed owner name
                response.extend_from_slice(&record_type.to_be_bytes());
                response.extend_from_slice(&[0x00, 0x01]); // IN
                response.extend_from_slice(&[0x00, 0x00, 0x00, 0x1e]); // TTL 30 seconds
                response.extend_from_slice(&address_length.to_be_bytes());
                if qtype == 1 {
                    response.extend_from_slice(&answer.expect("answer flag requires an address"));
                } else {
                    response.extend_from_slice(&[
                        0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x88, 0x88,
                    ]);
                }
            }
            let _ = socket.send_to(&response, peer).await;
        }
    });
    (address, server)
}

pub(crate) fn example_target() -> Target {
    Target::with_ips(
        "example.test".to_string(),
        443,
        vec!["127.0.0.1".parse().expect("valid IP")],
    )
    .expect("test assertion should succeed")
}

pub(crate) fn example_com_target() -> Target {
    Target::with_ips(
        "example.com".to_string(),
        443,
        vec!["93.184.216.34".parse().expect("valid IP")],
    )
    .expect("target should build")
}

pub(crate) fn example_com_loopback_target(port: u16) -> Target {
    Target::with_ips(
        "example.com".to_string(),
        port,
        vec![IpAddr::from([127, 0, 0, 1])],
    )
    .expect("test assertion should succeed")
}

/// A tarpit: accepts every connection and never answers, as a target that
/// went silent mid-scan. Returns its address, how many connections it
/// accepted, and its task.
pub(crate) async fn spawn_tarpit() -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("tarpit should bind");
    let addr = listener.local_addr().expect("tarpit addr");
    let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = std::sync::Arc::clone(&accepted);
    let server = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            held.push(socket);
        }
    });
    (addr, accepted, server)
}

/// A scan context for `ScanRequest::default()` against the tarpit at `addr`.
pub(crate) fn tarpit_scan_context(
    addr: std::net::SocketAddr,
) -> crate::scanner::phases::ScanContext {
    crate::scanner::phases::ScanContext::new(
        localhost_target(addr.port()),
        std::sync::Arc::new(crate::application::ScanRequest::default()),
        None,
        None,
    )
}

pub(crate) fn localhost_target(port: u16) -> Target {
    Target::with_ips(
        "localhost".to_string(),
        port,
        vec![IpAddr::from([127, 0, 0, 1])],
    )
    .unwrap()
}

/// Seed-only PKCS#8 ML-DSA-65 private key (FIPS 204), small enough to inline.
const ML_DSA_65_SEED_KEY_PEM: &[u8] = b"-----BEGIN PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMSBCKAIE6ytap4nSJ+2eid2csmiNuPpSVNu5x5zg6k
ECEZEo6g
-----END PRIVATE KEY-----
";

/// A self-signed `CN=localhost` certificate with an ML-DSA-65 key and
/// signature, plus its key, for servers that authenticate post-quantum only.
pub(crate) fn ml_dsa_65_self_signed() -> (
    openssl::pkey::PKey<openssl::pkey::Private>,
    openssl::x509::X509,
) {
    use openssl::asn1::Asn1Time;
    use openssl::hash::MessageDigest;
    use openssl::x509::{X509Builder, X509NameBuilder};

    let key = openssl::pkey::PKey::private_key_from_pem(ML_DSA_65_SEED_KEY_PEM)
        .expect("ML-DSA-65 key should load (OpenSSL 3.5+)");
    let mut name = X509NameBuilder::new().expect("name builder");
    name.append_entry_by_text("CN", "localhost").expect("CN");
    let name = name.build();
    let mut builder = X509Builder::new().expect("x509 builder");
    builder.set_version(2).expect("version");
    builder.set_subject_name(&name).expect("subject");
    builder.set_issuer_name(&name).expect("issuer");
    builder.set_pubkey(&key).expect("public key");
    builder
        .set_not_before(&Asn1Time::days_from_now(0).expect("not before"))
        .expect("set not before");
    builder
        .set_not_after(&Asn1Time::days_from_now(1).expect("not after"))
        .expect("set not after");
    builder
        .sign(&key, MessageDigest::null())
        .expect("ML-DSA signing takes no digest");
    (key, builder.build())
}

/// Spawn a TLS 1.3-only OpenSSL server that authenticates with only the
/// ML-DSA-65 certificate, answering `connections` handshakes.
pub(crate) fn spawn_ml_dsa_tls13_server(connections: usize) -> std::net::SocketAddr {
    use openssl::ssl::{SslAcceptor, SslMethod, SslVersion};

    let (key, cert) = ml_dsa_65_self_signed();
    let mut acceptor = SslAcceptor::mozilla_modern_v5(SslMethod::tls()).expect("acceptor");
    acceptor.set_private_key(&key).expect("private key");
    acceptor.set_certificate(&cert).expect("certificate");
    acceptor
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .expect("TLS 1.3 only");
    let acceptor = acceptor.build();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
    let addr = listener.local_addr().expect("listener address");
    std::thread::spawn(move || {
        for stream in listener.incoming().take(connections).flatten() {
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .expect("read timeout");
            // Probes may abandon the handshake after ServerHello.
            let _ = acceptor.accept(stream);
        }
    });
    addr
}

/// Spawn an OpenSSL server with a fresh self-signed RSA-2048 `CN=localhost`
/// certificate, TLS 1.0 to 1.2 at security level 0, after `configure` set its
/// ciphers, DH parameters or curves. It answers `connections` handshakes.
pub(crate) fn spawn_rsa_tls12_server(
    connections: usize,
    configure: impl FnOnce(&mut openssl::ssl::SslAcceptorBuilder),
) -> std::net::SocketAddr {
    use openssl::asn1::Asn1Time;
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::rsa::Rsa;
    use openssl::ssl::{SslAcceptor, SslMethod, SslOptions, SslVersion};
    use openssl::x509::{X509Builder, X509NameBuilder};

    let key = PKey::from_rsa(Rsa::generate(2048).expect("RSA key")).expect("RSA pkey");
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

    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).expect("acceptor");
    acceptor.set_private_key(&key).expect("private key");
    acceptor
        .set_certificate(&cert.build())
        .expect("certificate");
    acceptor.set_security_level(0);
    acceptor.clear_options(SslOptions::NO_TLSV1 | SslOptions::NO_TLSV1_1);
    acceptor
        .set_min_proto_version(Some(SslVersion::TLS1))
        .expect("TLS 1.0 floor");
    acceptor
        .set_max_proto_version(Some(SslVersion::TLS1_2))
        .expect("TLS 1.2 ceiling");
    configure(&mut acceptor);
    let acceptor = acceptor.build();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
    let addr = listener.local_addr().expect("listener address");
    std::thread::spawn(move || {
        for stream in listener.incoming().take(connections).flatten() {
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .expect("read timeout");
            // Refused probes fail the handshake; that is the point of them.
            let _ = acceptor.accept(stream);
        }
    });
    addr
}

/// Read one whole TLS record (such as the ClientHello) from `stream`, so a
/// test server answers after reading what the client sent.
pub(crate) async fn read_tls_record<S>(stream: &mut S) -> Vec<u8>
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut record = vec![0u8; 5];
    stream.read_exact(&mut record).await.expect("record header");
    let length = usize::from(u16::from_be_bytes([record[3], record[4]]));
    record.resize(5 + length, 0);
    stream
        .read_exact(&mut record[5..])
        .await
        .expect("record body");
    record
}

/// End a test server's reply on `stream` as a server that read the request
/// does: a FIN, then reading what the client still sends until it hangs up
/// (at most ten seconds). Closing with client data unread resets the
/// connection instead, and Winsock discards a reply that a reset follows.
pub(crate) async fn finish_reply<S>(stream: &mut S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    let _ = stream.shutdown().await;
    let mut sink = tokio::io::sink();
    let drain = tokio::io::copy(stream, &mut sink);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(10), drain).await;
}

/// A connect timeout long enough to see a loopback connect refused:
/// Winsock retries a SYN answered with a RST for about two seconds before
/// it reports the refusal, which other kernels report at once.
#[cfg(not(windows))]
pub(crate) fn refusal_timeout(elsewhere: std::time::Duration) -> std::time::Duration {
    elsewhere
}

/// A connect timeout long enough to see a loopback connect refused:
/// Winsock retries a SYN answered with a RST for about two seconds before
/// it reports the refusal, which other kernels report at once.
#[cfg(windows)]
pub(crate) fn refusal_timeout(elsewhere: std::time::Duration) -> std::time::Duration {
    elsewhere.max(std::time::Duration::from_secs(5))
}

/// A connection whose server wrote `answer` and then reset it (SO_LINGER 0
/// close), returned once the reset has reached the client socket.
pub(crate) fn connection_reset_after(answer: &[u8]) -> std::net::TcpStream {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
    let client =
        std::net::TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
    let (mut server, _) = listener.accept().expect("accept");
    std::io::Write::write_all(&mut server, answer).expect("answer");
    socket2::SockRef::from(&server)
        .set_linger(Some(std::time::Duration::ZERO))
        .expect("linger");
    drop(server);
    wait_until_disconnected(&client);
    client
}

/// Block until the kernel has processed the peer's reset on `stream`.
#[cfg(not(windows))]
pub(crate) fn wait_until_disconnected(stream: &std::net::TcpStream) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while socket2::SockRef::from(stream).peer_addr().is_ok() {
        assert!(
            std::time::Instant::now() < deadline,
            "the reset never arrived"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// Block until the kernel has processed the peer's reset on `stream`.
/// Winsock keeps answering `getpeername` on a reset socket, so the reset is
/// seen by peeking without blocking: an error or end of stream is the close
/// arriving, and bytes the server wrote before it (which loopback delivers
/// ahead of the RST) are left in place for the caller once they stop
/// changing.
#[cfg(windows)]
pub(crate) fn wait_until_disconnected(stream: &std::net::TcpStream) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    stream.set_nonblocking(true).expect("non-blocking peek");
    let mut buffer = [0u8; 4096];
    let mut stable_since: Option<(usize, std::time::Instant)> = None;
    loop {
        match stream.peek(&mut buffer) {
            Ok(0) => break,
            Ok(read) => match stable_since {
                Some((seen, since)) if seen == read => {
                    if since.elapsed() >= std::time::Duration::from_millis(200) {
                        break;
                    }
                }
                _ => stable_since = Some((read, std::time::Instant::now())),
            },
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => break,
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the reset never arrived"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    stream.set_nonblocking(false).expect("blocking again");
}

/// A per-client connection limiter in front of `upstream`, like wiz.world's
/// (about 30 connections in ten seconds): it forwards the first `burst`
/// connections of every `window` and resets the others once their first
/// bytes (the hello) arrive. Returns its address and the resets it sent.
pub(crate) async fn spawn_reset_limiter(
    upstream: std::net::SocketAddr,
    burst: usize,
    window: std::time::Duration,
) -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    use tokio::io::AsyncReadExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("limiter should bind");
    let addr = listener.local_addr().expect("limiter address");
    let resets = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = resets.clone();
    tokio::spawn(async move {
        let mut recent = std::collections::VecDeque::new();
        while let Ok((mut client, _)) = listener.accept().await {
            let now = tokio::time::Instant::now();
            while recent
                .front()
                .is_some_and(|seen: &tokio::time::Instant| now - *seen > window)
            {
                recent.pop_front();
            }
            recent.push_back(now);
            let throttled = recent.len() > burst;
            let counter = counter.clone();
            tokio::spawn(async move {
                if throttled {
                    let mut hello = [0u8; 64];
                    if client.read(&mut hello).await.is_ok_and(|read| read > 0) {
                        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        client.set_zero_linger().expect("linger should be set");
                    }
                    return;
                }
                if let Ok(mut server) = tokio::net::TcpStream::connect(upstream).await {
                    // Either side closing ends the forwarding.
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                }
            });
        }
    });
    (addr, resets)
}

/// A proxy in front of `upstream` that resets (once their first bytes
/// arrive) the connections numbered in `resets`, counting from 0, and
/// forwards the others: a server, or a limiter, resetting chosen probes.
pub(crate) async fn spawn_reset_proxy(
    upstream: std::net::SocketAddr,
    resets: &'static [usize],
) -> std::net::SocketAddr {
    use tokio::io::AsyncReadExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("proxy should bind");
    let addr = listener.local_addr().expect("proxy address");
    tokio::spawn(async move {
        let mut index = 0;
        while let Ok((mut client, _)) = listener.accept().await {
            let reset = resets.contains(&index);
            index += 1;
            tokio::spawn(async move {
                if reset {
                    let mut hello = [0u8; 64];
                    if client.read(&mut hello).await.is_ok_and(|read| read > 0) {
                        client.set_zero_linger().expect("linger should be set");
                    }
                    return;
                }
                if let Ok(mut server) = tokio::net::TcpStream::connect(upstream).await {
                    // Either side closing ends the forwarding.
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                }
            });
        }
    });
    addr
}

/// A pacer with millisecond waits, registered for `addr` so that the scan's
/// testers join it: a fixture that resets or closes connections costs no
/// 10 s cooldown. Keep it alive for the test.
pub(crate) fn fast_backend_pacer(
    addr: std::net::SocketAddr,
) -> crate::utils::backend_pacer::ProbePacer {
    let pacer = crate::utils::backend_pacer::ProbePacer::new(
        crate::utils::backend_pacer::RateLimitBackoff {
            cooldown: std::time::Duration::from_millis(20),
            initial_interval: std::time::Duration::from_millis(1),
            max_interval: std::time::Duration::from_millis(2),
            rate_window: std::time::Duration::from_millis(40),
            block_cooldown: std::time::Duration::from_millis(40),
            max_block_cooldown: std::time::Duration::from_millis(80),
            recovery_window: std::time::Duration::from_secs(60),
        },
    );
    crate::utils::backend_pacer::register(&[addr], &pacer);
    pacer
}
