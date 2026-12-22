use super::*;

#[test]
fn inconclusive_vulnerability_probe_is_classified_separately() {
    assert!(VulnSslResult::Inconclusive.is_inconclusive());
    assert!(!VulnSslResult::Failed.is_inconclusive());
}

#[tokio::test]
async fn blocking_tls_stream_sets_socket_mode_and_timeouts() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test listener should bind");
    let addr = listener
        .local_addr()
        .expect("listener address should exist");
    let client = TcpStream::connect(addr)
        .await
        .expect("test client should connect");
    let (_server, _) = listener
        .accept()
        .await
        .expect("test connection should accept");

    let stream = into_blocking_std_stream(client, Duration::from_secs(2))
        .expect("Tokio stream should become a configured blocking stream");

    assert_eq!(
        stream
            .read_timeout()
            .expect("read timeout should be readable"),
        Some(Duration::from_secs(2))
    );
    assert_eq!(
        stream
            .write_timeout()
            .expect("write timeout should be readable"),
        Some(Duration::from_secs(2))
    );
}

#[test]
fn fallback_dns_resolver_builds_without_system_configuration() {
    build_fallback_resolver().expect("fallback DNS resolver should build");
}

#[test]
fn system_resolver_uses_fallback_when_system_configuration_is_missing() {
    let mut fallback_called = false;
    build_resolver_from_system_configuration(
        Err::<(), _>(()),
        |()| unreachable!("system resolver builder must not run without configuration"),
        || {
            fallback_called = true;
            build_fallback_resolver()
        },
    )
    .expect("missing system configuration should use the fallback resolver");

    assert!(fallback_called);
}

#[test]
fn production_resolver_builders_fall_back_when_system_configuration_fails() {
    // Mirrors `build_system_resolver` with the same builder functions and a
    // failing system-configuration result of the production type.
    fn missing<B, E: From<&'static str>>(
        _: &std::result::Result<B, E>,
    ) -> std::result::Result<B, E> {
        Err(E::from("system resolver configuration unavailable"))
    }
    let system = TokioResolver::builder_tokio();
    build_resolver_from_system_configuration(
        missing(&system),
        build_resolver_from_system_builder,
        build_fallback_resolver,
    )
    .expect("missing system configuration uses the fallback resolver");
    if system.is_ok() {
        build_resolver_from_system_configuration(
            system,
            build_resolver_from_system_builder,
            build_fallback_resolver,
        )
        .expect("available system configuration builds the system resolver");
    }
}

#[test]
fn resolver_build_errors_keep_system_or_fallback_context() {
    let system_error = match map_system_resolver_build_result::<&str>(Err("system failure")) {
        Ok(_) => panic!("system resolver build error should be preserved"),
        Err(error) => error.to_string(),
    };
    assert!(system_error.contains("failed to build DNS resolver from system configuration"));
    assert!(system_error.contains("system failure"));

    let fallback_error = match map_fallback_resolver_build_result::<&str>(Err("fallback failure")) {
        Ok(_) => panic!("fallback resolver build error should be preserved"),
        Err(error) => error.to_string(),
    };
    assert!(fallback_error.contains("failed to build fallback DNS resolver"));
    assert!(fallback_error.contains("fallback failure"));
}

#[test]
fn system_dns_resolver_builds_from_available_configuration() {
    build_system_resolver().expect("system DNS resolver should build or use its fallback");
}

#[tokio::test]
async fn resolver_cache_miss_uses_injected_dns_server_and_caches_public_addresses() {
    let (resolver, server) =
        crate::utils::test_support::spawn_local_dns_resolver(Some([8, 8, 8, 8]), 0).await;
    let cache = crate::utils::dns_cache::DnsCache::new(Duration::from_secs(60));

    let resolved =
        resolve_hostname_with_resolver_factory("local-dns.example.test", false, &cache, || {
            Ok(resolver)
        })
        .await
        .expect("mock DNS should resolve the public test address");

    assert!(resolved.contains(&IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    assert!(resolved.contains(&"2001:4860:4860::8888".parse().unwrap()));
    assert_eq!(cache.get("local-dns.example.test").await, Some(resolved));
    server.abort();
}

#[tokio::test]
async fn resolver_cache_miss_preserves_dns_errors_and_hostname_context() {
    let (resolver, server) = crate::utils::test_support::spawn_local_dns_resolver(None, 3).await;
    let cache = crate::utils::dns_cache::DnsCache::new(Duration::from_secs(60));

    let error = resolve_hostname_with_resolver_factory(
        "missing-local-dns.example.test",
        false,
        &cache,
        || Ok(resolver),
    )
    .await
    .expect_err("NXDOMAIN should be returned as a DNS resolution failure");

    assert!(matches!(error, TlsError::DnsResolutionFailed { .. }));
    assert!(error.to_string().contains("missing-local-dns.example.test"));
    assert!(cache.get("missing-local-dns.example.test").await.is_none());
    server.abort();
}

async fn spawn_self_signed_tls_server(max_accepts: usize) -> SocketAddr {
    crate::utils::insecure_tls::ensure_ring_provider();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("test certificate should generate");
    let cert_der = cert.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
    );
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("test certificate should configure");
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("TLS listener should bind");
    let addr = listener
        .local_addr()
        .expect("TLS listener address should exist");

    tokio::spawn(async move {
        for _ in 0..max_accepts {
            if let Ok(Ok((stream, _))) =
                tokio::time::timeout(Duration::from_secs(2), listener.accept()).await
            {
                let _ = tokio::time::timeout(Duration::from_secs(2), acceptor.accept(stream)).await;
            }
        }
    });
    addr
}

#[tokio::test]
async fn dns_cache_hit_diagnostics_are_trace_only_and_redacted() {
    use std::{
        io::Write,
        sync::{Arc, Mutex},
    };
    use tracing::instrument::WithSubscriber;
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone)]
    struct Output(Arc<Mutex<Vec<u8>>>);
    struct Writer(Arc<Mutex<Vec<u8>>>);

    impl Write for Writer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Output {
        type Writer = Writer;

        fn make_writer(&'a self) -> Self::Writer {
            Writer(self.0.clone())
        }
    }

    let hostname = format!("dns-cache-test-{}.example.com", std::process::id());
    crate::utils::dns_cache::global_cache()
        .insert(
            hostname.clone(),
            vec!["8.8.8.8".parse().expect("public IP should parse")],
        )
        .await;

    let output = Output(Arc::new(Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .json()
        .without_time()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(output.clone())
        .finish();
    resolve_hostname(&hostname)
        .with_subscriber(crate::test_tracing::dispatch(subscriber))
        .await
        .expect("cached public address should resolve");

    let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
    let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
    assert_eq!(event["level"], "TRACE");
    assert_eq!(event["fields"]["event_name"], "dns_cache.hit");
    assert!(!output.contains(&hostname));
}

#[tokio::test]
async fn dns_cache_miss_resolves_validates_and_caches_results() {
    use std::{net::Ipv4Addr, time::Duration};

    let cache = crate::utils::dns_cache::DnsCache::new(Duration::from_secs(60));
    let public_ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let resolved = cache_dns_result("cache-miss.example", false, &cache, Ok(vec![public_ip]))
        .await
        .expect("public DNS results should resolve");
    assert_eq!(resolved, vec![public_ip]);
    assert_eq!(cache.get("cache-miss.example").await, Some(vec![public_ip]));

    let empty_cache = crate::utils::dns_cache::DnsCache::new(Duration::from_secs(60));
    let empty = cache_dns_result("empty-dns.example", false, &empty_cache, Ok(Vec::new()))
        .await
        .expect_err("empty DNS results should fail");
    assert!(empty.to_string().contains("No IP addresses found"));

    let private_cache = crate::utils::dns_cache::DnsCache::new(Duration::from_secs(60));
    let private_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let private = cache_dns_result(
        "private-dns.example",
        false,
        &private_cache,
        Ok(vec![private_ip]),
    )
    .await
    .expect_err("private DNS results should fail SSRF validation");
    assert!(private.to_string().contains("SSRF validation failed"));
    assert!(matches!(
        private,
        TlsError::InvalidInput { ref message } if message.contains("--allow-private")
    ));
    assert!(private_cache.get("private-dns.example").await.is_none());

    let failure_cache = crate::utils::dns_cache::DnsCache::new(Duration::from_secs(60));
    let resolver_error = cache_dns_result(
        "failed-dns.example",
        false,
        &failure_cache,
        Err(TlsError::DnsResolutionFailed {
            hostname: "failed-dns.example".to_string(),
            source: std::io::Error::other("synthetic DNS failure"),
        }),
    )
    .await
    .expect_err("resolver errors should propagate");
    assert!(resolver_error.to_string().contains("synthetic DNS failure"));
    assert!(failure_cache.get("failed-dns.example").await.is_none());
}

#[tokio::test]
async fn test_split_target_host_port_hostname() {
    let (hostname, port) =
        split_target_host_port("example.com").expect("test assertion should succeed");
    assert_eq!(hostname, "example.com");
    assert_eq!(port, None);
}

#[tokio::test]
async fn test_split_target_host_port_with_port() {
    let (hostname, port) =
        split_target_host_port("example.com:8443").expect("test assertion should succeed");
    assert_eq!(hostname, "example.com");
    assert_eq!(port, Some(8443));
}

#[test]
fn test_split_target_host_port_trims_outer_whitespace() {
    let (hostname, port) =
        split_target_host_port("  example.com:8443\t").expect("target should be trimmed");
    assert_eq!(hostname, "example.com");
    assert_eq!(port, Some(8443));
}

#[test]
fn test_split_target_host_port_trims_host_port_components() {
    let (hostname, port) =
        split_target_host_port("example.com : 8443").expect("target should be normalized");
    assert_eq!(hostname, "example.com");
    assert_eq!(port, Some(8443));
}

#[test]
fn test_split_target_host_port_rejects_blank_host_before_port() {
    let err = split_target_host_port(" :443").expect_err("blank host should fail");
    assert!(err.to_string().contains("Target host cannot be empty"));
}

#[tokio::test]
async fn test_split_target_host_port_url() {
    let (hostname, port) =
        split_target_host_port("https://example.com:8443").expect("test assertion should succeed");
    assert_eq!(hostname, "example.com");
    assert_eq!(port, Some(8443));
}

#[test]
fn test_split_target_host_port_uses_known_url_default_ports() {
    let (hostname, port) = split_target_host_port("http://example.com")
        .expect("HTTP URL should parse with known default port");
    assert_eq!(hostname, "example.com");
    assert_eq!(port, Some(80));

    let (hostname, port) = split_target_host_port("https://example.com")
        .expect("HTTPS URL should parse with known default port");
    assert_eq!(hostname, "example.com");
    assert_eq!(port, Some(443));
}

#[test]
fn test_split_target_host_port_rejects_malformed_url() {
    let err =
        split_target_host_port("https://[").expect_err("malformed target URLs should be rejected");

    assert!(matches!(err, crate::error::TlsError::UrlParseError(_)));
}

#[test]
fn test_split_target_host_port_rejects_non_http_url_scheme() {
    let err = split_target_host_port("ftp://example.com:21")
        .expect_err("non-HTTP target URL schemes should fail");
    assert!(err.to_string().contains("Unsupported target URL scheme"));
}

#[test]
fn test_split_target_host_port_rejects_url_port_zero() {
    let err =
        split_target_host_port("https://example.com:0").expect_err("URL port zero should fail");
    assert!(err.to_string().contains("Port must be between"));
}

#[test]
fn test_split_target_host_port_rejects_url_credentials() {
    let err = split_target_host_port("https://user@example.com:443")
        .expect_err("target URL credentials should fail");
    assert!(err.to_string().contains("must not contain credentials"));
}

#[test]
fn test_split_target_host_port_rejects_url_path_query_fragment() {
    for input in [
        "https://example.com/path",
        "https://example.com?target=other",
        "https://example.com#fragment",
    ] {
        let err = split_target_host_port(input).expect_err("decorated target URL should fail");
        assert!(
            err.to_string()
                .contains("must not include a path, query, or fragment")
        );
    }
}

#[tokio::test]
async fn test_parse_target_ip() {
    let target = Target::parse("93.184.216.34:443")
        .await
        .expect("test assertion should succeed");
    assert_eq!(target.hostname, "93.184.216.34");
    assert_eq!(target.port, 443);
    assert_eq!(target.ip_addresses.len(), 1);
}

#[tokio::test]
async fn test_parse_target_raw_ipv6_without_port() {
    let target = Target::parse("2001:4860:4860::8888")
        .await
        .expect("test assertion should succeed");
    assert_eq!(target.hostname, "2001:4860:4860::8888");
    assert_eq!(target.port, 443);
    assert_eq!(target.ip_addresses.len(), 1);
}

#[tokio::test]
async fn test_parse_target_bracketed_ipv6_with_port() {
    let target = Target::parse("[2001:4860:4860::8888]:443")
        .await
        .expect("test assertion should succeed");
    assert_eq!(target.hostname, "2001:4860:4860::8888");
    assert_eq!(target.port, 443);
    assert_eq!(target.ip_addresses.len(), 1);
}

#[tokio::test]
async fn test_parse_target_rejects_invalid_hostname_before_dns() {
    let err = Target::parse("bad host:443")
        .await
        .expect_err("invalid hostname should fail validation");

    assert!(err.to_string().contains("Invalid target hostname"));
}

#[cfg_attr(windows, ignore = "closed-port error semantics differ on Windows")]
#[tokio::test]
async fn test_connect_with_timeout_maps_connection_refused() {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 1));

    for _ in 0..16 {
        let err = connect_with_timeout(addr, std::time::Duration::from_millis(100), None)
            .await
            .expect_err("closed loopback port should be refused");

        assert!(
            matches!(err, crate::TlsError::ConnectionRefused { .. }),
            "unexpected error: {err:?}"
        );
    }
}

#[test]
fn tcp_connect_error_preserves_non_refusal_io_context() {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 443));

    match map_tcp_connect_error(addr, std::io::Error::other("synthetic network failure")) {
        crate::TlsError::IoError { source } => {
            assert_eq!(source.kind(), std::io::ErrorKind::Other);
            assert_eq!(source.to_string(), "synthetic network failure");
        }
        error => panic!("unexpected TCP connect error mapping: {error:?}"),
    }
}

#[tokio::test]
async fn test_connection_succeeds_against_loopback_listener() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback listener should bind");
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _accepted = listener.accept().await.expect("connection should arrive");
    });

    test_connection(addr, Duration::from_secs(1), None)
        .await
        .expect("connection probe should succeed");
    server.await.expect("loopback peer should finish");
}

#[tokio::test]
async fn test_connection_succeeds_with_retry_configuration() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback listener should bind");
    let addr = listener
        .local_addr()
        .expect("listener address should exist");
    let server = tokio::spawn(async move {
        let _accepted = listener.accept().await.expect("connection should arrive");
    });

    test_connection(
        addr,
        Duration::from_secs(1),
        Some(&crate::utils::retry::RetryConfig::no_retry()),
    )
    .await
    .expect("connection probe with retry configuration should succeed");
    server.await.expect("loopback peer should finish");
}

#[tokio::test]
async fn connect_with_timeout_routes_through_the_scoped_http_proxy() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("proxy listener should bind");
    let proxy_addr = proxy.local_addr().expect("proxy address should exist");
    let server = tokio::spawn(async move {
        let (stream, _) = proxy.accept().await.expect("proxy should accept");
        let mut reader = BufReader::new(stream);
        let mut request = Vec::new();
        loop {
            let mut line = Vec::new();
            reader
                .read_until(b'\n', &mut line)
                .await
                .expect("CONNECT request should be readable");
            request.extend_from_slice(&line);
            if line == b"\r\n" {
                break;
            }
        }
        assert!(request.starts_with(b"CONNECT 192.0.2.1:443 HTTP/1.1\r\n"));
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("proxy rejection should be sent");
    });

    let target = SocketAddr::from(([192, 0, 2, 1], 443));
    let error = network_runtime::scope_proxy(Some(format!("http://{proxy_addr}")), async {
        connect_with_timeout(target, Duration::from_secs(1), None).await
    })
    .await
    .expect_err("proxy rejection should fail the connection");
    server.await.expect("proxy fixture should finish");

    assert!(error.to_string().contains("Proxy connection failed"));
    assert!(error.to_string().contains("502 Bad Gateway"));
}

#[tokio::test]
async fn into_blocking_std_stream_configures_socket_timeouts() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback listener should bind");
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr)
        .await
        .expect("loopback connection should succeed");
    let _peer = listener.accept().await.expect("connection should arrive");

    let timeout = Duration::from_secs(3);
    let stream = into_blocking_std_stream(client, timeout)
        .expect("valid socket timeout should configure the std stream");
    assert_eq!(stream.read_timeout().unwrap(), Some(timeout));
    assert_eq!(stream.write_timeout().unwrap(), Some(timeout));
}

#[tokio::test]
async fn into_blocking_std_stream_rejects_zero_socket_timeout() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback listener should bind");
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .expect("loopback connection should succeed");
    let _peer = listener.accept().await.expect("connection should arrive");

    let error = into_blocking_std_stream(client, Duration::ZERO)
        .expect_err("zero socket timeout should be rejected");
    assert!(error.to_string().contains("read timeout"));
}

#[test]
fn stream_setup_failures_preserve_the_operation_context() {
    for operation in [
        "failed to convert Tokio TCP stream to std::net::TcpStream",
        "failed to switch TCP stream to blocking mode",
        "failed to configure TCP read timeout",
        "failed to configure TCP write timeout",
    ] {
        let error = map_stream_setup::<()>(
            Err(std::io::Error::other("injected socket failure")),
            operation,
        )
        .expect_err("socket setup failures should be mapped");

        assert!(error.to_string().contains(operation));
        assert!(error.to_string().contains("injected socket failure"));
    }
}

#[tokio::test]
async fn blocking_task_join_failure_keeps_its_context() {
    let task = tokio::spawn(async {});
    task.abort();
    let join_error = task
        .await
        .expect_err("aborted blocking task fixture should return a join error");

    let error = map_blocking_join_error(join_error);

    assert!(error.to_string().contains("Spawn blocking failed"));
}

#[tokio::test]
async fn connect_with_starttls_without_protocol_returns_plain_tcp_stream() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.write_all(b"ready").await.unwrap();
    });

    let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()]).unwrap();
    let mut stream =
        connect_with_starttls_target(addr, Duration::from_secs(1), None, &target, None, false)
            .await
            .expect("no STARTTLS protocol should leave a plain TCP stream");
    let mut greeting = [0; 5];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(&greeting, b"ready");
    server.await.unwrap();
}

#[tokio::test]
async fn connect_with_starttls_maps_negotiation_failure() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.unwrap();
    });

    let err = connect_with_starttls(
        addr,
        Duration::from_secs(1),
        Some(crate::starttls::StarttlsProtocol::SMTP),
        "example.test",
        false,
    )
    .await
    .expect_err("a closed plaintext connection should fail STARTTLS negotiation");
    assert!(matches!(err, crate::TlsError::StarttlsError { .. }));
    server.await.unwrap();
}

#[test]
fn test_split_target_host_port_rejects_extra_colons() {
    let err = split_target_host_port("example.com:443:extra")
        .expect_err("should reject malformed host:port input");
    assert!(
        err.to_string()
            .contains("Invalid target format: use [IPv6]:port")
    );
}

#[test]
fn test_split_target_host_port_rejects_bracketed_hostname() {
    let err = split_target_host_port("[example.com]:443")
        .expect_err("bracketed syntax should only accept IPv6 literals");
    assert!(
        err.to_string()
            .contains("Bracketed targets must contain an IPv6 address")
    );
}

#[test]
fn test_split_target_host_port_rejects_bracketed_ipv4() {
    let err = split_target_host_port("[192.0.2.1]:443")
        .expect_err("bracketed syntax should only accept IPv6 literals");
    assert!(
        err.to_string()
            .contains("Bracketed targets must contain an IPv6 address")
    );
}

#[test]
fn test_split_target_host_port_rejects_unclosed_ipv6_bracket() {
    let error = split_target_host_port("[2001:db8::1")
        .expect_err("unclosed IPv6 bracket should be rejected");

    assert!(error.to_string().contains("missing closing bracket"));
}

#[test]
fn test_split_target_host_port_accepts_bracketed_ipv6_without_port() {
    assert_eq!(
        split_target_host_port("[2001:db8::1]").expect("bracketed IPv6 should parse"),
        ("2001:db8::1".to_string(), None)
    );
}

#[test]
fn test_split_target_host_port_parses_bracketed_ipv6_with_port() {
    assert_eq!(
        split_target_host_port("[2001:db8::1]:8443")
            .expect("bracketed IPv6 with a port should parse"),
        ("2001:db8::1".to_string(), Some(8443))
    );
}

#[test]
fn test_split_target_host_port_rejects_invalid_bracketed_ipv6_port() {
    let error = split_target_host_port("[2001:db8::1]:not-a-port")
        .expect_err("invalid IPv6 target ports should be rejected");

    assert!(error.to_string().contains("Invalid port number"));
}

#[test]
fn test_split_target_host_port_rejects_suffix_after_bracketed_ipv6() {
    let error = split_target_host_port("[2001:db8::1]extra")
        .expect_err("unexpected IPv6 suffix should be rejected");

    assert!(
        error
            .to_string()
            .contains("Invalid format after IPv6 address")
    );
}

#[tokio::test]
async fn test_parse_target_with_explicit_port_override() {
    let target = Target::parse_with_port_override("93.184.216.34:443", Some(8443))
        .await
        .expect("test assertion should succeed");
    assert_eq!(target.hostname, "93.184.216.34");
    assert_eq!(target.port, 8443);
}

#[tokio::test]
async fn target_parse_with_private_resolution_accepts_an_ip_literal_offline() {
    let target = Target::parse_with_port_override_and_private("127.0.0.1", None, true)
        .await
        .expect("IP literals should resolve without DNS");

    assert_eq!(target.hostname, "127.0.0.1");
    assert_eq!(target.ip_addresses, vec![IpAddr::from([127, 0, 0, 1])]);
}

#[tokio::test]
async fn target_parse_with_private_resolution_resolves_local_hostnames() {
    let target = Target::parse_with_port_override_and_private("localhost", None, true)
        .await
        .expect("private-resolution mode should resolve localhost");

    assert_eq!(target.hostname, "localhost");
    assert!(target.ip_addresses.iter().all(|ip| ip.is_loopback()));
    assert!(!target.ip_addresses.is_empty());
}

#[tokio::test]
async fn test_parse_target_rejects_zero_port_override() {
    let err = Target::parse_with_port_override("93.184.216.34:443", Some(0))
        .await
        .expect_err("zero port override should fail");
    assert!(err.to_string().contains("Port must be between"));
}

#[test]
fn test_canonical_target_brackets_ipv6() {
    assert_eq!(canonical_target("2001:db8::1", 443), "[2001:db8::1]:443");
}

#[test]
fn test_display_target_host_brackets_only_ipv6() {
    assert_eq!(display_target_host("2001:db8::1"), "[2001:db8::1]");
    assert_eq!(display_target_host("example.com"), "example.com");
}

#[test]
fn test_canonical_target_strips_existing_brackets() {
    assert_eq!(canonical_target("[2001:db8::1]", 443), "[2001:db8::1]:443");
}

#[test]
fn test_sni_hostname_for_target_omits_ip_literals_without_override() {
    assert_eq!(sni_hostname_for_target("93.184.216.34", None), None);
    assert_eq!(sni_hostname_for_target("2001:db8::1", None), None);
    assert_eq!(sni_hostname_for_target("127.1", None), None);
    assert_eq!(
        sni_hostname_for_target("example.com", None),
        Some("example.com".to_string())
    );
}

#[test]
fn test_sni_hostname_for_target_prefers_override() {
    assert_eq!(
        sni_hostname_for_target("93.184.216.34", Some("sni.example")),
        Some("sni.example".to_string())
    );
}

#[test]
fn test_openssl_hostname_and_sni_omits_sni_for_ip_targets() {
    let (hostname, use_sni) = openssl_hostname_and_sni("93.184.216.34", None);
    assert_eq!(hostname, "93.184.216.34");
    assert!(!use_sni);
}

#[test]
fn test_starttls_port_detection() {
    assert!(is_starttls_port(25)); // SMTP
    assert!(is_starttls_port(143)); // IMAP
    assert!(is_starttls_port(4190)); // Sieve
    assert!(!is_starttls_port(443)); // HTTPS
    assert!(!is_starttls_port(465)); // SMTPS
}

#[test]
fn test_default_starttls_protocol() {
    assert_eq!(default_starttls_protocol(25), Some("smtp"));
    assert_eq!(default_starttls_protocol(143), Some("imap"));
    assert_eq!(default_starttls_protocol(4190), Some("sieve"));
    assert_eq!(default_starttls_protocol(443), None);
}

#[test]
fn test_with_ips_valid() {
    let target = Target::with_ips(
        "example.com".to_string(),
        443,
        vec!["93.184.216.34".parse().unwrap()],
    );
    assert!(target.is_ok());
    let target = target.unwrap();
    assert_eq!(target.hostname, "example.com");
    assert_eq!(target.port, 443);
    assert_eq!(target.ip_addresses.len(), 1);
}

#[test]
fn test_with_ips_empty_fails() {
    let result = Target::with_ips("example.com".to_string(), 443, vec![]);
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("at least one IP"));
}

#[test]
fn test_with_ips_empty_hostname_fails() {
    let result = Target::with_ips(
        " \t ".to_string(),
        443,
        vec!["93.184.216.34".parse().unwrap()],
    );
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("hostname"));
}

#[test]
fn test_with_ips_invalid_hostname_fails() {
    let result = Target::with_ips(
        "bad host".to_string(),
        443,
        vec!["93.184.216.34".parse().unwrap()],
    );
    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("Invalid target hostname")
    );
}

#[test]
fn test_with_ips_rejects_invalid_internationalized_hostname() {
    // A non-ASCII name goes through IDNA conversion, which rejects the space
    // before the RFC 1123 check ever runs.
    let error = Target::with_ips(
        "bü cher.de".to_string(),
        443,
        vec!["93.184.216.34".parse().unwrap()],
    )
    .expect_err("an invalid IDN must not build a target")
    .to_string();
    assert!(error.contains("Invalid target hostname"), "{error}");
    assert!(error.contains("internationalized domain name"), "{error}");
}

#[test]
fn test_deserialize_target_empty_ips_fails() {
    let result = serde_json::from_str::<Target>(
        r#"{"hostname":"example.com","port":443,"ip_addresses":[]}"#,
    );
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("at least one IP"));
}

#[test]
fn test_deserialize_target_empty_hostname_fails() {
    let result = serde_json::from_str::<Target>(
        r#"{"hostname":"","port":443,"ip_addresses":["93.184.216.34"]}"#,
    );
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("hostname"));
}

#[test]
fn test_deserialize_target_invalid_hostname_fails() {
    let result = serde_json::from_str::<Target>(
        r#"{"hostname":"bad host","port":443,"ip_addresses":["93.184.216.34"]}"#,
    );
    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("Invalid target hostname")
    );
}

#[test]
fn test_primary_ip_and_socket_addrs() {
    let ip: IpAddr = "192.0.2.10".parse().expect("test assertion should succeed");
    let target = Target::with_ips("example.com".to_string(), 8443, vec![ip])
        .expect("test assertion should succeed");
    assert_eq!(target.primary_ip().expect("primary IP should exist"), ip);
    let addrs = target.socket_addrs();
    assert_eq!(addrs.len(), 1);
    assert_eq!(addrs[0].ip(), ip);
    assert_eq!(addrs[0].port(), 8443);
}

#[test]
fn test_socket_addrs_multiple_ips() {
    let ips = vec!["192.0.2.10".parse().unwrap(), "192.0.2.11".parse().unwrap()];
    let target = Target::with_ips("example.com".to_string(), 443, ips.clone())
        .expect("test assertion should succeed");
    let addrs = target.socket_addrs();
    assert_eq!(addrs.len(), 2);
    assert_eq!(addrs[0].ip(), ips[0]);
    assert_eq!(addrs[1].ip(), ips[1]);
}

#[tokio::test]
async fn test_cipher_support_outcome_closed_port_is_inconclusive() {
    let target = Target::with_ips(
        "example.com".to_string(),
        9,
        vec!["127.0.0.1".parse().expect("valid IP")],
    )
    .expect("test assertion should succeed");

    let outcome = test_cipher_support_outcome(&target, "AES128-SHA", false, 1)
        .await
        .expect("test assertion should succeed");

    assert_eq!(outcome, CipherSupportOutcome::Inconclusive);
}

#[cfg_attr(windows, ignore = "TCP reset semantics differ on Windows")]
#[tokio::test]
async fn test_cipher_support_outcome_closed_handshake_is_inconclusive() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test assertion should succeed");
    let port = listener
        .local_addr()
        .expect("test assertion should succeed")
        .port();
    let accept_task = tokio::spawn(async move {
        let _ = listener.accept().await;
    });

    let target = Target::with_ips(
        "localhost".to_string(),
        port,
        vec!["127.0.0.1".parse().expect("valid IP")],
    )
    .expect("test assertion should succeed");

    let outcome = test_cipher_support_outcome(&target, "AES128-SHA", false, 1)
        .await
        .expect("test assertion should succeed");
    accept_task.await.expect("test assertion should succeed");

    assert_eq!(outcome, CipherSupportOutcome::Inconclusive);
}

#[tokio::test]
async fn test_cipher_support_outcome_tls_alert_is_not_supported() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback listener should bind");
    let address = listener
        .local_addr()
        .expect("loopback listener should have an address");
    let responder = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("TLS probe should connect");
        let mut client_hello = [0; 512];
        let _ = stream.read(&mut client_hello).await;
        stream
            .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
            .await
            .expect("TLS alert should be sent");
    });
    let target = Target::with_ips(
        "localhost".to_string(),
        address.port(),
        vec![IpAddr::from([127, 0, 0, 1])],
    )
    .expect("loopback target should be valid");

    let outcome = test_cipher_support_outcome(&target, "AES128-SHA", false, 1)
        .await
        .expect("a TLS alert is a conclusive cipher rejection");
    responder.await.expect("responder should finish");

    assert_eq!(outcome, CipherSupportOutcome::NotSupported);
}

#[tokio::test]
async fn test_cipher_support_outcome_ssl3_setup_failure_is_inconclusive() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test assertion should succeed");
    let port = listener
        .local_addr()
        .expect("test assertion should succeed")
        .port();
    let accept_task = tokio::spawn(async move {
        let _ = listener.accept().await;
    });

    let target = Target::with_ips(
        "localhost".to_string(),
        port,
        vec!["127.0.0.1".parse().expect("valid IP")],
    )
    .expect("test assertion should succeed");

    let outcome = test_cipher_support_outcome(&target, "EXP-RC4-MD5", true, 1)
        .await
        .expect("test assertion should succeed");
    accept_task.await.expect("test assertion should succeed");

    assert_eq!(outcome, CipherSupportOutcome::Inconclusive);
}

#[test]
fn ssl3_minimum_configuration_is_skipped_or_classified_as_inconclusive() {
    assert_eq!(
        configure_ssl3_minimum(false, || -> std::io::Result<()> {
            panic!("SSL3 must not be configured when it is disabled")
        }),
        Ok(())
    );
    assert_eq!(
        configure_ssl3_minimum(true, || Err("unsupported SSL3")),
        Err(CipherSupportOutcome::Inconclusive)
    );
    assert_eq!(configure_ssl3_minimum(true, || Ok::<_, ()>(())), Ok(()));
}

#[test]
fn ssl3_configuration_failure_skips_the_network_probe() {
    let result = run_after_ssl3_configuration(
        Err(CipherSupportOutcome::Inconclusive),
        Ok::<_, crate::TlsError>(CipherSupportOutcome::Inconclusive),
        Box::new(|| panic!("a failed SSL3 setup must skip the network probe")),
    );

    assert!(matches!(result, Ok(CipherSupportOutcome::Inconclusive)));

    let result = run_after_ssl3_configuration(
        Ok(()),
        Ok::<_, crate::TlsError>(CipherSupportOutcome::Inconclusive),
        Box::new(|| Ok(CipherSupportOutcome::Supported)),
    );
    assert!(matches!(result, Ok(CipherSupportOutcome::Supported)));
}

#[tokio::test]
async fn test_vuln_ssl_connection_outcome_closed_port_is_inconclusive() {
    let target = Target::with_ips(
        "example.com".to_string(),
        9,
        vec!["127.0.0.1".parse().expect("valid IP")],
    )
    .expect("test assertion should succeed");

    let outcome = test_vuln_ssl_connection_outcome(
        &target,
        VulnSslConfig::with_ciphers("AES128-SHA").with_timeout(1),
    )
    .await
    .expect("test assertion should succeed");

    assert_eq!(outcome, None);
}

#[tokio::test]
async fn ssl_and_cipher_probes_reject_targets_without_addresses() {
    let target = Target {
        hostname: "example.test".to_string(),
        port: 443,
        ip_addresses: Vec::new(),
    };

    assert!(matches!(
        try_vuln_ssl_connection(&target, VulnSslConfig::with_ciphers("AES128-SHA")).await,
        Err(TlsError::NoSocketAddresses)
    ));
    assert!(matches!(
        test_cipher_support_outcome(&target, "AES128-SHA", false, 1).await,
        Err(TlsError::NoSocketAddresses)
    ));
}

#[test]
fn vuln_ssl_setup_failure_is_inconclusive() {
    let error = openssl::ssl::HandshakeError::<std::net::TcpStream>::SetupFailure(
        openssl::error::ErrorStack::get(),
    );

    assert!(matches!(
        classify_vuln_ssl_handshake_error(error),
        VulnSslResult::Inconclusive
    ));
}

#[test]
fn vuln_ssl_want_write_handshake_error_is_inconclusive() {
    assert!(matches!(
        classify_vuln_ssl_error(openssl::ssl::ErrorCode::WANT_WRITE, "want write"),
        VulnSslResult::Inconclusive
    ));
}

#[tokio::test]
async fn test_vuln_ssl_connection_outcome_handshake_failure_is_inconclusive() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test assertion should succeed");
    let port = listener
        .local_addr()
        .expect("test assertion should succeed")
        .port();
    let accept_task = tokio::spawn(async move {
        let (_socket, _) = listener
            .accept()
            .await
            .expect("test assertion should succeed");
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    });

    let target = Target::with_ips(
        "localhost".to_string(),
        port,
        vec!["127.0.0.1".parse().expect("valid IP")],
    )
    .expect("test assertion should succeed");

    let outcome =
        test_vuln_ssl_connection_outcome(&target, VulnSslConfig::ssl3_only().with_timeout(1))
            .await
            .expect("test assertion should succeed");
    accept_task.await.expect("test assertion should succeed");

    assert_eq!(outcome, None);
}

#[tokio::test]
async fn test_vuln_ssl_connection_outcome_tls_alert_is_failed() {
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test assertion should succeed");
    let port = listener
        .local_addr()
        .expect("test assertion should succeed")
        .port();
    let accept_task = tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
            let _ = socket.write_all(&alert).await;
        }
    });

    let target = Target::with_ips(
        "localhost".to_string(),
        port,
        vec!["127.0.0.1".parse().expect("valid IP")],
    )
    .expect("test assertion should succeed");

    let outcome = test_vuln_ssl_connection_outcome(
        &target,
        VulnSslConfig::with_ciphers("AES128-SHA").with_timeout(1),
    )
    .await
    .expect("TLS alert should be a conclusive handshake failure");
    accept_task.await.expect("test assertion should succeed");

    assert_eq!(outcome, Some(false));
}

#[tokio::test]
async fn successful_loopback_tls_handshake_reports_cipher_support() {
    let addr = spawn_self_signed_tls_server(2).await;
    let target = Target::with_ips(
        "localhost".to_string(),
        addr.port(),
        vec![IpAddr::from([127, 0, 0, 1])],
    )
    .expect("test target should be valid");
    let config = VulnSslConfig::with_ciphers("AES128-GCM-SHA256").with_timeout(2);

    assert_eq!(
        test_vuln_ssl_connection_outcome(&target, config)
            .await
            .expect("TLS probe should complete"),
        Some(true)
    );
    assert_eq!(
        test_cipher_support_outcome(&target, "AES128-GCM-SHA256", false, 2)
            .await
            .expect("cipher probe should complete"),
        CipherSupportOutcome::Supported
    );
}

#[tokio::test]
async fn unavailable_local_cipher_configuration_is_inconclusive() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback listener should bind");
    let address = listener
        .local_addr()
        .expect("loopback listener should have an address");
    let target = Target::with_ips(
        "localhost".to_string(),
        address.port(),
        vec![IpAddr::from([127, 0, 0, 1])],
    )
    .expect("loopback target should be valid");

    assert!(matches!(
        try_vuln_ssl_connection(
            &target,
            VulnSslConfig::with_ciphers("INVALID-CIPHER-NOT-IN-OPENSSL").with_timeout(1),
        )
        .await
        .expect("local cipher configuration failure should remain a probe outcome"),
        VulnSslResult::Inconclusive
    ));
    assert_eq!(
        test_cipher_support_outcome(&target, "INVALID-CIPHER-NOT-IN-OPENSSL", false, 1)
            .await
            .expect("unsupported local cipher should remain inconclusive"),
        CipherSupportOutcome::Inconclusive
    );
}

#[tokio::test]
async fn test_resolve_hostname_short_circuit_ip() {
    // Use a public IP address (Google DNS) to avoid SSRF validation
    let ips = resolve_hostname("8.8.8.8")
        .await
        .expect("test assertion should succeed");
    assert_eq!(ips.len(), 1);
    assert_eq!(ips[0], "8.8.8.8".parse::<IpAddr>().unwrap());
}

#[tokio::test]
async fn dns_cache_hits_return_public_ips_and_reject_private_ips() {
    let cache = crate::utils::dns_cache::global_cache();
    let public_host = "coverage-cache-hit-public.invalid";
    let public_ip = "8.8.8.8".parse::<IpAddr>().unwrap();
    cache.insert(public_host.to_string(), vec![public_ip]).await;

    assert_eq!(
        resolve_hostname(public_host)
            .await
            .expect("a public cached result should be returned without DNS lookup"),
        vec![public_ip]
    );

    let private_host = "coverage-cache-hit-private.invalid";
    cache
        .insert(private_host.to_string(), vec!["127.0.0.1".parse().unwrap()])
        .await;
    let error = resolve_hostname(private_host)
        .await
        .expect_err("a private cached result must be rejected by SSRF validation");
    assert!(
        error.to_string().contains("DNS rebinding attack"),
        "{error}"
    );
}

#[tokio::test]
async fn test_resolve_hostname_rejects_obfuscated_ip_notation() {
    let err = resolve_hostname("127.1")
        .await
        .expect_err("obfuscated IP notation should be rejected");

    assert!(err.to_string().contains("obfuscated IP notation"));
}

#[test]
fn transport_anomaly_classifier_recognizes_case_insensitive_network_failures() {
    for error in [
        "unexpected EOF while reading",
        "Connection reset",
        "reset by peer",
        "connection refused",
        "operation timed out",
        "request timeout",
        "socket closed",
        "no protocols available",
        "shutdown while in init",
        "OpenSSL errno=54",
    ] {
        assert!(
            is_transport_anomaly_error(error),
            "expected a transport anomaly: {error}"
        );
    }
}

#[test]
fn transport_anomaly_classifier_does_not_mistake_tls_alerts_for_transport_errors() {
    for error in [
        "tlsv1 alert handshake failure",
        "unsupported protocol",
        "no shared cipher",
    ] {
        assert!(
            !is_transport_anomaly_error(error),
            "protocol-level rejection should remain distinguishable: {error}"
        );
    }
}

#[test]
fn vuln_ssl_config_builders_preserve_probe_options() {
    let default = VulnSslConfig::default();
    assert_eq!(default.timeout_secs, 5);
    assert!(default.min_version.is_none());
    assert!(default.max_version.is_none());
    assert!(default.cipher_list.is_none());
    assert!(default.verify_hostname);
    assert!(default.starttls.is_none());
    assert!(default.starttls_hostname.is_none());
    assert!(!default.starttls_server_mode);

    let ssl3 = VulnSslConfig::ssl3_only();
    assert_eq!(ssl3.min_version, Some(openssl::ssl::SslVersion::SSL3));
    assert_eq!(ssl3.max_version, Some(openssl::ssl::SslVersion::SSL3));

    let tls10 = VulnSslConfig::tls10_with_ciphers("AES128-SHA");
    assert_eq!(tls10.min_version, Some(openssl::ssl::SslVersion::TLS1));
    assert_eq!(tls10.max_version, Some(openssl::ssl::SslVersion::TLS1));
    assert_eq!(tls10.cipher_list, Some("AES128-SHA"));

    let export = VulnSslConfig::export_cipher("EXP-RC4-MD5")
        .with_timeout(9)
        .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP))
        .with_starttls_hostname(Some("mail.example.test".to_string()))
        .with_starttls_server_mode(true);
    assert_eq!(export.min_version, Some(openssl::ssl::SslVersion::SSL3));
    assert_eq!(export.cipher_list, Some("EXP-RC4-MD5"));
    assert_eq!(export.timeout_secs, 9);
    assert_eq!(
        export.starttls,
        Some(crate::starttls::StarttlsProtocol::SMTP)
    );
    assert_eq!(
        export.starttls_hostname.as_deref(),
        Some("mail.example.test")
    );
    assert!(export.starttls_server_mode);
    assert_eq!(
        VulnSslConfig::with_ciphers("AES128-SHA").cipher_list,
        Some("AES128-SHA")
    );
}

#[tokio::test]
async fn vulnerability_and_cipher_boolean_helpers_return_false_for_closed_ports() {
    let target = Target::with_ips(
        "example.com".to_string(),
        9,
        vec!["127.0.0.1".parse().expect("valid IP")],
    )
    .expect("test assertion should succeed");

    assert!(
        !test_vuln_ssl_connection(&target, VulnSslConfig::default())
            .await
            .expect("unavailable connection is a probe outcome")
    );
    assert!(
        !test_cipher_support(&target, "AES128-SHA", false, 1)
            .await
            .expect("unavailable connection is a probe outcome")
    );
}

#[test]
fn test_primary_ip() {
    let target = Target::with_ips(
        "example.com".to_string(),
        443,
        vec![
            "93.184.216.34".parse().unwrap(),
            "93.184.216.35".parse().unwrap(),
        ],
    )
    .unwrap();
    let primary: IpAddr = "93.184.216.34".parse().unwrap();
    assert_eq!(
        target.primary_ip().expect("primary IP should exist"),
        primary
    );
}

#[test]
fn test_primary_ip_empty_target_returns_error() {
    let target = Target {
        hostname: "example.com".to_string(),
        port: 443,
        ip_addresses: vec![],
    };
    let err = target
        .primary_ip()
        .expect_err("empty target should not have a primary IP");
    assert!(err.to_string().contains("at least one IP address"));
}

#[test]
fn test_parse_port_invalid() {
    let result = parse_port("not-a-port");
    assert!(result.is_err());
}

#[test]
fn test_parse_port_rejects_zero() {
    let result = parse_port("0");
    assert!(result.is_err());
}

#[test]
fn test_parse_port_valid() {
    let port = parse_port("443").expect("test assertion should succeed");
    assert_eq!(port, 443);
}

#[test]
fn test_default_starttls_protocol_additional_ports() {
    assert_eq!(default_starttls_protocol(587), Some("smtp"));
    assert_eq!(default_starttls_protocol(2525), Some("smtp"));
    assert_eq!(default_starttls_protocol(3306), Some("mysql"));
}

#[test]
fn test_starttls_port_and_protocol_mappings() {
    assert!(is_starttls_port(21));
    assert!(is_starttls_port(110));
    assert!(is_starttls_port(119));
    assert!(is_starttls_port(389));
    assert!(is_starttls_port(587));
    assert!(is_starttls_port(4190));
    assert!(is_starttls_port(5222));
    assert!(is_starttls_port(5269));
    assert!(is_starttls_port(24));
    assert!(is_starttls_port(23));
    assert!(is_starttls_port(5432));
    assert_eq!(default_starttls_protocol(21), Some("ftp"));
    assert_eq!(default_starttls_protocol(110), Some("pop3"));
    assert_eq!(default_starttls_protocol(119), Some("nntp"));
    assert_eq!(default_starttls_protocol(389), Some("ldap"));
    assert_eq!(default_starttls_protocol(465), None);
    assert_eq!(default_starttls_protocol(24), Some("lmtp"));
    assert_eq!(default_starttls_protocol(23), Some("telnet"));
    assert_eq!(default_starttls_protocol(5222), Some("xmpp"));
    assert_eq!(default_starttls_protocol(5269), Some("xmpp-server"));
    assert_eq!(default_starttls_protocol(5432), Some("postgres"));
}

#[test]
fn test_normalize_dns_hostname_strips_single_trailing_dot() {
    assert_eq!(
        normalize_dns_hostname("example.com.".to_string()),
        "example.com"
    );
}

#[test]
fn test_normalize_dns_hostname_leaves_dotless_name_untouched() {
    assert_eq!(
        normalize_dns_hostname("example.com".to_string()),
        "example.com"
    );
}

#[test]
fn test_normalize_dns_hostname_preserves_ip_literal() {
    assert_eq!(normalize_dns_hostname("192.0.2.1".to_string()), "192.0.2.1");
}

#[test]
fn test_normalize_dns_hostname_preserves_dotted_ip_literal() {
    assert_eq!(
        normalize_dns_hostname("192.0.2.1.".to_string()),
        "192.0.2.1."
    );
}

#[test]
fn test_normalize_dns_hostname_keeps_bare_root_dot() {
    // "." is not a scannable host; leave it so resolution fails loudly rather
    // than collapsing to an empty hostname.
    assert_eq!(normalize_dns_hostname(".".to_string()), ".");
}

#[test]
fn test_server_name_for_hostname_accepts_normalized_fqdn() {
    // After normalization a rooted FQDN must yield a valid rustls ServerName.
    let normalized = normalize_dns_hostname("example.com.".to_string());
    assert!(server_name_for_hostname(&normalized).is_ok());
}

#[test]
fn test_server_name_for_hostname_normalizes_rooted_fqdn() {
    assert!(server_name_for_hostname("example.com.").is_ok());
}

#[test]
fn test_server_name_for_hostname_rejects_obfuscated_ip() {
    assert!(server_name_for_hostname("127.1").is_err());
}

#[test]
fn test_with_ips_normalizes_rooted_fqdn_hostname() {
    use std::net::{IpAddr, Ipv4Addr};
    let target = Target::with_ips(
        " example.com. ".to_string(),
        443,
        vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))],
    )
    .expect("valid target");
    // The --ip override and custom-resolver paths build Targets via with_ips;
    // the hostname must be canonicalized identically to the DNS path.
    assert_eq!(target.hostname, "example.com");
}

#[test]
fn validating_resolver_builders_cover_system_and_fallback_configurations() {
    build_system_validating_resolver().expect("validating system resolver should build");
    build_validating_fallback_resolver().expect("validating fallback resolver should build");
    if let Ok(builder) = TokioResolver::builder_tokio() {
        build_validating_resolver_from_system_builder(builder)
            .expect("validating resolver should build from the system configuration");
    }
}
