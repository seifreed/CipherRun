use super::*;

fn response(bytes: &[u8], read_body: bool) -> LegacyResponse {
    read_response(&mut &bytes[..], read_body).unwrap()
}

fn body(bytes: &[u8]) -> String {
    response(bytes, true).body.unwrap()
}

#[test]
fn skips_informational_heads_and_reads_the_body_only_when_asked() {
    let bytes = b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    let without = response(bytes, false);
    assert_eq!(without.status, StatusCode::OK);
    assert!(without.body.is_none());
    assert!(!without.headers.contains_key("link"));
    assert_eq!(body(bytes), "hi");
    let switching = response(b"HTTP/1.1 101 Switching Protocols\r\n\r\n", true);
    assert_eq!(switching.status, StatusCode::SWITCHING_PROTOCOLS);
}

#[test]
fn frames_the_body_as_rfc_9112_says() {
    assert_eq!(
        body(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcdef"),
        "abc"
    );
    assert_eq!(body(b"HTTP/1.1 200 OK\r\n\r\nuntil close"), "until close");
    assert_eq!(body(b"HTTP/1.1 204 No Content\r\n\r\nignored"), "");
    assert_eq!(body(b"HTTP/1.1 304 Not Modified\r\n\r\nignored"), "");
    assert_eq!(
        body(b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\nall of it"),
        "all of it"
    );
    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: Chunked\r\n\r\n3;a=b\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
    assert_eq!(body(chunked), "abcde");
    // `chunked, gzip`: chunked is not the final coding, read until close.
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n3\r\nabc";
    assert_eq!(body(raw), "3\r\nabc");
}

#[test]
fn a_body_cut_short_or_malformed_keeps_what_arrived() {
    let (logs, guard) = crate::test_tracing::capture_json_logs();
    assert_eq!(
        body(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n5\r\nde"),
        "abcde"
    );
    assert_eq!(
        body(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n"),
        "ab"
    );
    assert_eq!(
        body(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"),
        ""
    );
    drop(guard);
    let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
    assert_eq!(
        logs.matches("http.headers.body.read_failed").count(),
        3,
        "{logs}"
    );
    assert!(logs.contains("invalid chunk size"), "{logs}");
}

/// A reader over `bytes` that counts what was taken from it.
struct Counted<'a> {
    bytes: &'a [u8],
    taken: std::rc::Rc<std::cell::Cell<usize>>,
}

impl Read for Counted<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.bytes.read(buffer)?;
        self.taken.set(self.taken.get() + read);
        Ok(read)
    }
}

/// A chunk-size or terminator line that never ends stops at 16 KiB instead
/// of buffering everything the server sends.
#[test]
fn an_endless_chunk_line_is_not_buffered() {
    let endless = vec![b'1'; 8 * 1024 * 1024];
    for (prefix, expected) in [(&b""[..], ""), (b"3\r\nabc", "abc")] {
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        let bytes = [&head[..], prefix, &endless].concat();
        let taken = std::rc::Rc::new(std::cell::Cell::new(0));
        let mut reader = Counted {
            bytes: &bytes,
            taken: std::rc::Rc::clone(&taken),
        };
        let body = read_response(&mut reader, true).unwrap().body.unwrap();
        drop(guard);
        assert_eq!(body, expected);
        assert!(taken.get() < 256 * 1024, "read {} bytes", taken.get());
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("chunk line exceeds 16384 bytes"), "{logs}");
    }
}

#[test]
fn the_body_is_capped() {
    let (logs, guard) = crate::test_tracing::capture_json_logs();
    let mut plain = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    plain.extend(std::iter::repeat_n(b'a', MAX_BODY + 10));
    assert_eq!(body(&plain).len(), MAX_BODY);

    let mut chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    let chunk = MAX_BODY / 2 + 1;
    for _ in 0..3 {
        chunked.extend(format!("{chunk:x}\r\n").bytes());
        chunked.extend(std::iter::repeat_n(b'b', chunk));
        chunked.extend(b"\r\n");
    }
    chunked.extend(b"0\r\n\r\n");
    assert_eq!(body(&chunked).len(), MAX_BODY);
    drop(guard);
    let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
    assert_eq!(
        logs.matches("http.headers.body.truncated").count(),
        2,
        "{logs}"
    );
}

#[test]
fn rejects_truncated_and_oversized_heads() {
    let error = read_response(&mut &b"HTTP/1.1 200 OK\r\n"[..], true)
        .err()
        .unwrap();
    assert!(error.to_string().contains("connection closed"), "{error}");
    let oversized = [b"HTTP/1.1 200 OK\r\nX: ".as_slice(), &[b'a'; 70 * 1024]].concat();
    let error = read_response(&mut &oversized[..], true).err().unwrap();
    assert!(error.to_string().contains("exceed 64 KiB"), "{error}");
    let error = read_response(&mut &b"SIP/2.0 200 OK\r\n\r\n"[..], true)
        .err()
        .unwrap();
    assert!(error.to_string().contains("invalid status line"), "{error}");
}

#[test]
fn browser_connector_loads_the_client_identity() {
    let leaf = rcgen::generate_simple_self_signed(vec!["client.test".into()]).unwrap();
    let issuer = rcgen::generate_simple_self_signed(vec!["ca.test".into()]).unwrap();
    let key = leaf.signing_key.serialize_pem();
    let chain = format!("{}{}{key}", leaf.cert.pem(), issuer.cert.pem());
    assert!(browser_connector(Some(chain.as_bytes())).is_ok());
    assert!(browser_connector(None).is_ok());

    let error = browser_connector(Some(key.as_bytes())).err().unwrap();
    assert!(error.to_string().contains("no certificate"), "{error}");
    assert!(browser_connector(Some(leaf.cert.pem().as_bytes())).is_err());
}

/// A handshake with an anonymous-suite server (no certificate) or a
/// certificate server, through a client that accepts any server.
fn handshake(cipher: &str) -> openssl::ssl::SslStream<std::net::TcpStream> {
    let acceptor =
        crate::vulnerabilities::test_support::legacy_cipher_acceptor(SslVersion::TLS1_2, cipher);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let tls = acceptor.accept(socket);
        std::thread::sleep(Duration::from_millis(200));
        drop(tls);
    });
    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
    builder.set_verify(SslVerifyMode::NONE);
    crate::utils::legacy_openssl::accept_legacy_servers(&mut builder).unwrap();
    let stream = std::net::TcpStream::connect(addr).unwrap();
    builder.build().connect("localhost", stream).unwrap()
}

#[test]
fn verify_peer_rejects_what_the_verifier_rejects() {
    crate::utils::insecure_tls::ensure_ring_provider();
    let provider = Arc::new(crate::utils::rustls_provider::default_provider());
    let verifier = rustls_platform_verifier::Verifier::new(provider).unwrap();

    let anonymous = handshake("AECDH-AES128-SHA");
    let error = verify_peer(&verifier, anonymous.ssl(), "localhost").unwrap_err();
    assert!(error.to_string().contains("no certificate"), "{error}");

    let signed = handshake("ECDHE-ECDSA-AES128-SHA");
    let error = verify_peer(&verifier, signed.ssl(), "bad name!").unwrap_err();
    assert!(error.to_string().contains("invalid server name"), "{error}");
    let error = verify_peer(&verifier, signed.ssl(), "localhost").unwrap_err();
    assert!(matches!(error, TlsError::CertificateError(_)), "{error:?}");
}

#[tokio::test]
async fn a_silent_server_times_out() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let held = tokio::spawn(async move {
        let accepted = listener.accept().await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        drop(accepted);
    });
    let request = LegacyRequest {
        connect: Connect::Direct(address),
        port: address.port(),
        server_name: "localhost",
        method: &reqwest::Method::HEAD,
        path: "/",
        headers: HeaderMap::new(),
        identity_pem: None,
        verifier: None,
        read_body: true,
        timeout: Duration::from_millis(300),
    };
    let error = fetch(request).await.err().unwrap();
    assert!(error.to_string().contains("timed out"), "{error}");
    held.abort();
}

/// A proxy that accepts and never answers CONNECT: the request deadline and
/// the CONNECT reply wait (bounded by the same timeout) end it together, well
/// before the 10 s cap on the CONNECT reply.
#[tokio::test]
async fn a_proxy_that_never_answers_connect_hits_the_request_deadline() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let held = tokio::spawn(async move {
        let accepted = listener.accept().await;
        tokio::time::sleep(Duration::from_secs(30)).await;
        drop(accepted);
    });
    let proxy = ProxyConfig::parse(&format!("http://{address}")).unwrap();
    let timeout = Duration::from_millis(300);
    let request = LegacyRequest {
        connect: Connect::Proxy {
            proxy: &proxy,
            host: "example.com",
        },
        port: 443,
        server_name: "example.com",
        method: &reqwest::Method::GET,
        path: "/",
        headers: HeaderMap::new(),
        identity_pem: None,
        verifier: None,
        read_body: false,
        timeout,
    };
    let started = std::time::Instant::now();
    let error = fetch(request).await.err().unwrap();
    let message = error.to_string();
    assert!(
        message == timed_out(timeout).to_string() || message.contains("Proxy response timeout"),
        "{error}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    held.abort();
}

#[tokio::test]
async fn a_server_that_dribbles_its_handshake_hits_the_request_deadline() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    // Every byte arrives well within the socket timeouts, so no single read
    // times out inside OpenSSL; only the whole-request deadline ends it.
    let dribbler = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut hello = [0u8; 4096];
        assert!(stream.read(&mut hello).await.unwrap() > 0, "no ClientHello");
        stream
            .write_all(&[0x16, 0x03, 0x03, 0x40, 0x00])
            .await
            .unwrap();
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if stream.write_all(&[0x02]).await.is_err() {
                break;
            }
        }
    });
    let timeout = Duration::from_millis(400);
    let request = LegacyRequest {
        connect: Connect::Direct(address),
        port: address.port(),
        server_name: "example.com",
        method: &reqwest::Method::GET,
        path: "/",
        headers: HeaderMap::new(),
        identity_pem: None,
        verifier: None,
        read_body: false,
        timeout,
    };
    let started = std::time::Instant::now();
    let error = fetch(request).await.err().unwrap();
    assert_eq!(error.to_string(), timed_out(timeout).to_string());
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    // Closing the server ends the blocking exchange still reading from it.
    dribbler.abort();
}

/// An exchange whose socket timeouts are `timeout`, with no outer deadline.
fn exchange(timeout: Duration) -> Exchange {
    Exchange {
        server_name: "localhost".to_string(),
        bytes: b"HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec(),
        identity_pem: None,
        verifier: None,
        read_body: false,
        timeout,
    }
}

fn blocking_client(address: std::net::SocketAddr, timeout: Duration) -> std::net::TcpStream {
    let stream = std::net::TcpStream::connect(address).unwrap();
    stream.set_read_timeout(Some(timeout)).unwrap();
    stream.set_write_timeout(Some(timeout)).unwrap();
    stream
}

/// The socket timeout equals the request timeout, so it can expire before
/// the outer deadline is polled: a server silent during the handshake, or
/// after it, is still reported as a timeout, never a handshake failure.
#[test]
fn a_socket_timeout_is_reported_as_the_request_timeout() {
    let timeout = Duration::from_millis(200);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    // Each server holds its connection until the client has given up.
    let (release, released) = std::sync::mpsc::channel::<()>();
    let silent = std::thread::spawn(move || {
        let held = listener.accept().unwrap();
        // An error only means the client side already panicked.
        let _released = released.recv();
        drop(held);
    });
    let error = exchange(timeout)
        .run(blocking_client(address, timeout))
        .err()
        .unwrap();
    assert_eq!(error.to_string(), "timed out after 200ms");
    release.send(()).unwrap();
    silent.join().unwrap();

    let acceptor = crate::vulnerabilities::test_support::legacy_cipher_acceptor(
        SslVersion::TLS1_2,
        "ECDHE-ECDSA-AES128-SHA",
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let mute = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let tls = acceptor.accept(socket).unwrap();
        // An error only means the client side already panicked.
        let _released = released.recv();
        drop(tls);
    });
    let error = exchange(timeout)
        .run(blocking_client(address, timeout))
        .err()
        .unwrap();
    assert_eq!(error.to_string(), "timed out after 200ms");
    release.send(()).unwrap();
    mute.join().unwrap();
}

/// Other handshake failures stay handshake failures.
#[test]
fn a_handshake_failure_that_is_not_a_timeout_is_reported_as_one() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let plaintext = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.write_all(b"SSH-2.0-OpenSSH_9.9\r\n").unwrap();
    });
    let timeout = Duration::from_secs(5);
    let error = exchange(timeout)
        .run(blocking_client(address, timeout))
        .err()
        .unwrap();
    plaintext.join().unwrap();
    assert!(
        matches!(error, TlsError::InvalidHandshake { .. }),
        "{error:?}"
    );
    let setup = handshake_error(
        HandshakeError::SetupFailure(openssl::error::ErrorStack::get()),
        timeout,
    );
    assert!(
        matches!(setup, TlsError::InvalidHandshake { .. }),
        "{setup:?}"
    );
}

/// A CBC-only TLS 1.2 server answers through the fallback, and the DEBUG
/// handshake event names the negotiated protocol and suite.
#[tokio::test]
async fn a_cbc_only_server_answers_and_the_handshake_is_logged() {
    let acceptor = crate::vulnerabilities::test_support::legacy_cipher_acceptor(
        SslVersion::TLS1_2,
        "ECDHE-ECDSA-AES128-SHA",
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let mut tls = acceptor.accept(socket).unwrap();
        let mut request = [0u8; 1024];
        let read = tls.read(&mut request).unwrap();
        assert!(request[..read].starts_with(b"GET / HTTP/1.1\r\n"));
        tls.write_all(b"HTTP/1.1 200 OK\r\nX-Frame-Options: DENY\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
    });
    let (logs, guard) = crate::test_tracing::capture_json_logs();
    let mut headers = HeaderMap::new();
    headers.insert(reqwest::header::HOST, "localhost".parse().unwrap());
    let response = fetch(LegacyRequest {
        connect: Connect::Direct(address),
        port: address.port(),
        server_name: "localhost",
        method: &reqwest::Method::GET,
        path: "/",
        headers,
        identity_pem: None,
        verifier: None,
        read_body: true,
        timeout: Duration::from_secs(5),
    })
    .await
    .unwrap();
    drop(guard);
    server.join().unwrap();

    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.headers["x-frame-options"], "DENY");
    assert_eq!(response.body.as_deref(), Some("ok"));
    let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
    let event = logs
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|event| event["fields"]["event_name"] == "http.headers.openssl.handshake")
        .unwrap_or_else(|| panic!("handshake event missing: {logs}"));
    assert_eq!(event["level"], "DEBUG");
    assert_eq!(event["fields"]["protocol"], "TLSv1.2");
    assert_eq!(event["fields"]["cipher"], "ECDHE-ECDSA-AES128-SHA");
}

/// Whether the browser connector completes a TLS 1.2 handshake with an RSA
/// server configured by `configure`.
fn browser_handshake_with(configure: impl FnOnce(&mut openssl::ssl::SslAcceptorBuilder)) -> bool {
    let address = crate::utils::test_support::spawn_rsa_tls12_server(1, configure);
    let stream = std::net::TcpStream::connect(address).unwrap();
    browser_connector(None)
        .unwrap()
        .configure()
        .unwrap()
        .verify_hostname(false)
        .connect("localhost", stream)
        .is_ok()
}

/// Chrome's signature algorithms and groups are pinned, not left to the
/// OpenSSL build: a server that can sign only with SHA-1 (Chrome 117+) or
/// SHA-224, or that offers only P-521, fails as it fails in Chrome, while
/// an ordinary RSA server still answers.
#[test]
fn the_browser_connector_offers_only_chrome_signatures_and_groups() {
    let restricted = |sigalgs: &'static str, groups: &'static str| {
        move |acceptor: &mut openssl::ssl::SslAcceptorBuilder| {
            acceptor
                .set_cipher_list("ECDHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0")
                .unwrap();
            acceptor.set_sigalgs_list(sigalgs).unwrap();
            acceptor.set_groups_list(groups).unwrap();
        }
    };
    assert!(browser_handshake_with(restricted("RSA+SHA256", "P-256")));
    assert!(!browser_handshake_with(restricted("RSA+SHA1", "P-256")));
    assert!(!browser_handshake_with(restricted("RSA+SHA224", "P-256")));
    assert!(!browser_handshake_with(restricted("RSA+SHA256", "P-521")));
    assert!(browser_groups().contains("X25519"));
}
