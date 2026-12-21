use super::*;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

/// What the fake proxy saw.
#[derive(Debug, Default, Clone)]
pub(crate) struct ProxySeen {
    pub methods: Vec<u8>,
    pub credentials: Option<(String, String)>,
    pub atyp: u8,
    pub destination: String,
}

/// Scripted SOCKS5 server behaviour.
#[derive(Debug, Clone)]
pub(crate) struct FakeProxy {
    /// Reply to the greeting (version, method).
    pub method_reply: [u8; 2],
    /// RFC 1929 status to send when the client authenticates.
    pub auth_status: u8,
    /// Full CONNECT reply.
    pub connect_reply: Vec<u8>,
    /// Relay the tunnel to the requested destination after a success reply.
    pub relay: bool,
}

impl FakeProxy {
    pub(crate) fn relaying(method: u8) -> Self {
        Self {
            method_reply: [SOCKS_VERSION, method],
            auth_status: 0,
            connect_reply: vec![SOCKS_VERSION, 0, 0, ATYP_IPV4, 127, 0, 0, 1, 0x04, 0x38],
            relay: true,
        }
    }

    fn replying(connect_reply: Vec<u8>) -> Self {
        Self {
            connect_reply,
            relay: false,
            ..Self::relaying(METHOD_NO_AUTH)
        }
    }
}

/// Start a one-connection fake SOCKS5 proxy; returns its port and what it saw.
pub(crate) async fn fake_proxy(script: FakeProxy) -> (u16, tokio::task::JoinHandle<ProxySeen>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let mut seen = ProxySeen::default();
        let mut head = [0u8; 2];
        client.read_exact(&mut head).await.unwrap();
        seen.methods = vec![0u8; usize::from(head[1])];
        client.read_exact(&mut seen.methods).await.unwrap();
        client.write_all(&script.method_reply).await.unwrap();
        match script.method_reply[1] {
            METHOD_NO_AUTH => {}
            METHOD_USER_PASS => {
                let user = read_field(&mut client, true).await;
                let pass = read_field(&mut client, false).await;
                seen.credentials = Some((user, pass));
                client
                    .write_all(&[USER_PASS_VERSION, script.auth_status])
                    .await
                    .unwrap();
                if script.auth_status != 0 {
                    return seen;
                }
            }
            _ => return seen,
        }
        let mut request = [0u8; 4];
        if client.read_exact(&mut request).await.is_err() {
            return seen;
        }
        seen.atyp = request[3];
        let host = match request[3] {
            ATYP_IPV4 => {
                let mut ip = [0u8; 4];
                client.read_exact(&mut ip).await.unwrap();
                std::net::Ipv4Addr::from(ip).to_string()
            }
            ATYP_IPV6 => {
                let mut ip = [0u8; 16];
                client.read_exact(&mut ip).await.unwrap();
                format!("[{}]", std::net::Ipv6Addr::from(ip))
            }
            _ => {
                let len = client.read_u8().await.unwrap();
                let mut name = vec![0u8; usize::from(len)];
                client.read_exact(&mut name).await.unwrap();
                String::from_utf8(name).unwrap()
            }
        };
        let port = client.read_u16().await.unwrap();
        seen.destination = format!("{host}:{port}");
        client.write_all(&script.connect_reply).await.unwrap();
        if script.relay {
            let target = if host == "localhost" {
                format!("127.0.0.1:{port}")
            } else {
                seen.destination.clone()
            };
            let mut upstream = TcpStream::connect(target).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        }
        seen
    });
    (port, handle)
}

async fn read_field(client: &mut TcpStream, versioned: bool) -> String {
    if versioned {
        assert_eq!(client.read_u8().await.unwrap(), USER_PASS_VERSION);
    }
    let len = client.read_u8().await.unwrap();
    let mut value = vec![0u8; usize::from(len)];
    client.read_exact(&mut value).await.unwrap();
    String::from_utf8(value).unwrap()
}

async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        stream.write_all(&buf).await.unwrap();
    });
    addr
}

pub(crate) fn proxy_at(port: u16, credentials: Option<(&str, &str)>, remote: bool) -> Socks5Proxy {
    Socks5Proxy {
        host: "127.0.0.1".to_string(),
        port,
        username: credentials.map(|(user, _)| user.to_string()),
        password: credentials.map(|(_, pass)| pass.to_string()),
        resolution: if remote {
            Socks5Resolution::Remote
        } else {
            Socks5Resolution::Local
        },
    }
}

#[derive(Clone)]
struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn parse_accepts_socks_schemes_and_ignores_others() {
    let proxy = Socks5Proxy::parse("socks5://127.0.0.1").unwrap().unwrap();
    assert_eq!(proxy.port, DEFAULT_SOCKS_PORT);
    assert_eq!(proxy.resolution, Socks5Resolution::Local);
    assert!(!proxy.remote_dns());
    assert_eq!(proxy.authority(), "127.0.0.1:1080");

    let proxy = Socks5Proxy::parse(" SOCKS5H://us%3Aer:p%40ss@proxy.example.com:9050 ")
        .unwrap()
        .unwrap();
    assert_eq!(proxy.host, "proxy.example.com");
    assert_eq!(proxy.port, 9050);
    assert_eq!(proxy.username.as_deref(), Some("us:er"));
    assert_eq!(proxy.password.as_deref(), Some("p@ss"));
    assert!(proxy.remote_dns());

    let proxy = Socks5Proxy::parse("socks5://[::1]:1081").unwrap().unwrap();
    assert_eq!(proxy.authority(), "[::1]:1081");

    assert!(
        Socks5Proxy::parse("proxy.example.com:8080")
            .unwrap()
            .is_none()
    );
    assert!(
        Socks5Proxy::parse("http://proxy.example.com")
            .unwrap()
            .is_none()
    );
    assert!(
        Socks5Proxy::parse("socks4://proxy.example.com")
            .unwrap()
            .is_none()
    );

    assert!(Socks5Proxy::parse("socks5://").is_err());
    assert!(Socks5Proxy::parse("socks5://:pw@host").is_err());
    let long = "u".repeat(256);
    let error = Socks5Proxy::parse(&format!("socks5://{long}:pw@host")).unwrap_err();
    assert!(
        error.to_string().contains("username exceeds 255"),
        "{error}"
    );
    let error = Socks5Proxy::parse(&format!("socks5://user:{long}@host")).unwrap_err();
    assert!(
        error.to_string().contains("password exceeds 255"),
        "{error}"
    );
}

#[test]
fn debug_output_redacts_credentials() {
    let proxy = proxy_at(1080, Some(("alice", "s3cret-pw")), false);
    let debug = format!("{proxy:?}");
    assert!(!debug.contains("alice"), "{debug}");
    assert!(!debug.contains("s3cret-pw"), "{debug}");
    assert!(debug.contains("authenticated: true"), "{debug}");
}

#[test]
fn connect_requests_encode_every_address_type() {
    let v4 = connect_request(Socks5Destination::Ip("192.0.2.1:22".parse().unwrap())).unwrap();
    assert_eq!(v4, [5, 1, 0, ATYP_IPV4, 192, 0, 2, 1, 0, 22]);
    let v6 = connect_request(Socks5Destination::Ip("[2001:db8::1]:22".parse().unwrap())).unwrap();
    assert_eq!(v6[3], ATYP_IPV6);
    assert_eq!(v6.len(), 4 + 16 + 2);
    let domain = connect_request(Socks5Destination::Domain("example.com.", 22)).unwrap();
    assert_eq!(&domain[3..5], &[ATYP_DOMAIN, 11]);
    assert_eq!(&domain[5..16], b"example.com");
    let long = "a".repeat(256);
    assert!(connect_request(Socks5Destination::Domain(&long, 22)).is_err());
    assert!(connect_request(Socks5Destination::Domain(".", 22)).is_err());
}

#[test]
fn reply_codes_have_rfc_descriptions() {
    let texts: Vec<&str> = (1..=9).map(reply_text).collect();
    assert_eq!(texts[0], "general SOCKS server failure");
    assert_eq!(texts[4], "connection refused");
    assert_eq!(texts[7], "address type not supported");
    assert_eq!(texts[8], "unassigned error");
    assert_eq!(
        texts.iter().collect::<std::collections::HashSet<_>>().len(),
        9
    );
}

#[tokio::test]
async fn no_auth_tunnel_relays_bytes_and_logs_without_secrets() {
    let logs = Arc::new(Mutex::new(Vec::new()));
    let writer_logs = Arc::clone(&logs);
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || LogWriter(Arc::clone(&writer_logs)))
        .finish();
    let _guard = crate::test_tracing::set_subscriber(subscriber);

    let echo = echo_server().await;
    let (port, seen) = fake_proxy(FakeProxy::relaying(METHOD_NO_AUTH)).await;
    let proxy = proxy_at(port, None, false);
    let mut stream = connect(&proxy, Socks5Destination::Ip(echo), Duration::from_secs(5))
        .await
        .unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
    drop(stream);
    let seen = seen.await.unwrap();
    assert_eq!(seen.methods, vec![METHOD_NO_AUTH]);
    assert_eq!(seen.atyp, ATYP_IPV4);
    assert_eq!(seen.destination, echo.to_string());

    let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
    assert!(logs.contains(CONNECTED_EVENT), "{logs}");
    assert!(logs.contains("\"outcome\":\"success\""), "{logs}");
}

#[tokio::test]
async fn username_password_tunnel_sends_rfc1929_credentials_and_domain() {
    let echo = echo_server().await;
    let (port, seen) = fake_proxy(FakeProxy::relaying(METHOD_USER_PASS)).await;
    let proxy = proxy_at(port, Some(("alice", "s3cret")), true);
    let mut stream = connect(
        &proxy,
        Socks5Destination::Domain("localhost", echo.port()),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    stream.write_all(b"pong").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong");
    drop(stream);
    let seen = seen.await.unwrap();
    assert_eq!(seen.methods, vec![METHOD_NO_AUTH, METHOD_USER_PASS]);
    assert_eq!(
        seen.credentials,
        Some(("alice".to_string(), "s3cret".to_string()))
    );
    assert_eq!(seen.atyp, ATYP_DOMAIN);
    assert_eq!(seen.destination, format!("localhost:{}", echo.port()));
}

#[tokio::test]
async fn user_without_password_sends_an_empty_password() {
    let (port, seen) = fake_proxy(FakeProxy {
        relay: false,
        ..FakeProxy::relaying(METHOD_USER_PASS)
    })
    .await;
    let mut proxy = proxy_at(port, Some(("bob", "")), false);
    proxy.password = None;
    connect(
        &proxy,
        Socks5Destination::Ip("[::1]:22".parse().unwrap()),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let seen = seen.await.unwrap();
    assert_eq!(seen.credentials, Some(("bob".to_string(), String::new())));
    assert_eq!(seen.atyp, ATYP_IPV6);
    assert_eq!(seen.destination, "[::1]:22");
}

async fn expect_failure(script: FakeProxy, credentials: Option<(&str, &str)>, needle: &str) {
    let (port, _seen) = fake_proxy(script).await;
    let proxy = proxy_at(port, credentials, false);
    let error = connect(
        &proxy,
        Socks5Destination::Ip("192.0.2.1:22".parse().unwrap()),
        Duration::from_secs(5),
    )
    .await
    .expect_err("proxy failure must surface");
    assert!(error.to_string().contains(needle), "{needle}: {error}");
    assert!(!error.to_string().contains("s3cret"), "{error}");
}

#[tokio::test]
async fn proxy_failures_are_reported_without_credentials() {
    let mut rejected = FakeProxy::relaying(METHOD_USER_PASS);
    rejected.auth_status = 1;
    expect_failure(rejected, Some(("alice", "s3cret")), "rejected the username").await;
    expect_failure(
        FakeProxy::relaying(METHOD_NONE_ACCEPTABLE),
        None,
        "none of the offered",
    )
    .await;
    expect_failure(
        FakeProxy::relaying(METHOD_USER_PASS),
        None,
        "not offered (2)",
    )
    .await;
    let mut socks4 = FakeProxy::relaying(METHOD_NO_AUTH);
    socks4.method_reply = [4, 0];
    expect_failure(socks4, None, "not a SOCKS5 proxy").await;
    expect_failure(
        FakeProxy::replying(vec![SOCKS_VERSION, 4, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0]),
        None,
        "CONNECT failed: host unreachable (reply 4)",
    )
    .await;
    expect_failure(
        FakeProxy::replying(vec![4, 0, 0, ATYP_IPV4]),
        None,
        "malformed CONNECT reply",
    )
    .await;
    expect_failure(
        FakeProxy::replying(vec![SOCKS_VERSION, 0, 0, 9]),
        None,
        "unknown address type 9",
    )
    .await;
    // Truncated bound address: the proxy closes mid-reply.
    expect_failure(
        FakeProxy::replying(vec![SOCKS_VERSION, 0, 0, ATYP_IPV6, 0]),
        None,
        "",
    )
    .await;
}

#[tokio::test]
async fn domain_and_ipv6_bound_addresses_are_consumed() {
    for reply in [
        vec![SOCKS_VERSION, 0, 0, ATYP_DOMAIN, 3, b'a', b'b', b'c', 0, 1],
        [vec![SOCKS_VERSION, 0, 0, ATYP_IPV6], vec![0; 18]].concat(),
    ] {
        let (port, _seen) = fake_proxy(FakeProxy::replying(reply)).await;
        connect(
            &proxy_at(port, None, false),
            Socks5Destination::Ip("192.0.2.1:22".parse().unwrap()),
            Duration::from_secs(5),
        )
        .await
        .expect("success reply with bound address");
    }
}

#[tokio::test]
async fn unreachable_and_silent_proxies_fail_within_the_timeout() {
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let error = connect(
        &proxy_at(port, None, false),
        Socks5Destination::Ip("192.0.2.1:22".parse().unwrap()),
        Duration::from_secs(5),
    )
    .await
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Failed to connect to SOCKS5 proxy"),
        "{error}"
    );

    let error = connect_proxy(&[], 1, Duration::from_secs(1))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("No IP addresses"), "{error}");

    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    let _hold = tokio::spawn(async move {
        let (stream, _) = silent.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        drop(stream);
    });
    let error = connect(
        &proxy_at(port, None, false),
        Socks5Destination::Ip("192.0.2.1:22".parse().unwrap()),
        Duration::from_millis(200),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, TlsError::Timeout { .. }), "{error}");
}

#[tokio::test]
async fn a_refused_destination_is_a_connection_refusal() {
    let refused = vec![SOCKS_VERSION, 5, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0];
    let (port, _seen) = fake_proxy(FakeProxy::replying(refused.clone())).await;
    let error = connect(
        &proxy_at(port, None, false),
        Socks5Destination::Ip("192.0.2.1:22".parse().unwrap()),
        Duration::from_secs(5),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(error, TlsError::ConnectionRefused { addr } if addr.port() == 22),
        "{error}"
    );

    let (port, _seen) = fake_proxy(FakeProxy::replying(refused)).await;
    let error = connect(
        &proxy_at(port, None, true),
        Socks5Destination::Domain("example.com", 22),
        Duration::from_secs(5),
    )
    .await
    .unwrap_err();
    assert!(
        error.to_string().contains("connection refused (reply 5)"),
        "{error}"
    );
}

/// A proxy address that never answers (blackholed route) must not consume
/// the whole budget: the next address of the proxy is tried, like the HTTP
/// CONNECT path does.
#[tokio::test]
async fn an_unreachable_proxy_address_falls_back_to_the_next_one() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accept = tokio::spawn(async move { listener.accept().await.is_ok() });
    // 192.0.2.0/24 (TEST-NET-1) is never routed.
    let blackholed: IpAddr = "192.0.2.1".parse().unwrap();
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    let started = std::time::Instant::now();
    let stream = connect_proxy(&[blackholed, loopback], port, Duration::from_millis(300))
        .await
        .expect("the reachable proxy address must be used");
    drop(stream);
    assert!(accept.await.unwrap());
    assert!(started.elapsed() < Duration::from_secs(5));

    let error = connect_proxy(&[blackholed], port, Duration::from_millis(100))
        .await
        .unwrap_err();
    assert!(
        matches!(error, TlsError::Timeout { .. })
            || error.to_string().contains("Failed to connect"),
        "{error}"
    );
}
