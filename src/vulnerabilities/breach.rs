// BREACH (Browser Reconnaissance and Exfiltration via Adaptive Compression of Hypertext)
// CVE-2013-3587
//
// BREACH exploits HTTP compression to extract secrets from HTTPS responses
// by observing changes in response sizes when injecting known data.
// Similar to CRIME but targets HTTP-level compression instead of TLS compression.

use crate::Result;
use crate::constants::TLS_HANDSHAKE_TIMEOUT;
use crate::utils::network::Target;

mod http_analysis;
mod result;

pub use result::BreachTestResult;

const BREACH_HTTP_RESPONSE_LIMIT: usize = 1024 * 1024;

/// BREACH vulnerability tester
pub struct BreachTester {
    target: Target,
    /// `User-Agent` and user-requested headers (`--user-agent`,
    /// `--reqheader`, `--basicauth`) sent with every probe request.
    request_headers: String,
    /// `--sni-name` override. When set it is sent as the TLS SNI and used as
    /// the HTTP `Host` header, so the probes reach the same virtual host the
    /// TLS phases scanned.
    sni_hostname: Option<String>,
    /// STARTTLS protocol of the scanned service, if any.
    starttls: Option<crate::starttls::StarttlsProtocol>,
}

/// The header check's default User-Agent, so both see the same page.
const DEFAULT_BREACH_USER_AGENT: &str = crate::utils::sneaky::BROWSER_USER_AGENT;

impl BreachTester {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            request_headers: format!("User-Agent: {DEFAULT_BREACH_USER_AGENT}\r\n"),
            sni_hostname: None,
            starttls: None,
        }
    }

    /// Mark the scanned service as STARTTLS: BREACH is then not tested,
    /// since the port speaks a mail/directory protocol, not HTTP over TLS.
    pub fn with_starttls(mut self, protocol: Option<crate::starttls::StarttlsProtocol>) -> Self {
        self.starttls = protocol;
        self
    }

    /// Send `sni_hostname` (from `--sni-name`) as the TLS SNI and HTTP `Host`
    /// of every probe instead of the target hostname.
    pub fn with_sni(mut self, sni_hostname: Option<String>) -> Self {
        self.sni_hostname = sni_hostname;
        self
    }

    /// Send the scan's HTTP options with every probe, like the HTTP header
    /// phase does: `user_agent` replaces the default `User-Agent` and
    /// `extra_headers` (from `--reqheader` / `--basicauth`) are appended.
    /// Header lines containing CR or LF are dropped so a value can never
    /// inject extra request lines.
    pub fn with_http_request_options(
        mut self,
        user_agent: Option<&str>,
        extra_headers: &[(String, String)],
    ) -> Self {
        let user_agent = user_agent.unwrap_or(DEFAULT_BREACH_USER_AGENT);
        let lines = std::iter::once(("User-Agent", user_agent))
            .chain(
                extra_headers
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_str())),
            )
            .filter(|(name, value)| !format!("{name}{value}").contains(['\r', '\n']))
            .map(|(name, value)| format!("{name}: {value}\r\n"));
        self.request_headers = lines.collect();
        self
    }

    fn probe_addr(&self) -> Result<std::net::SocketAddr> {
        crate::utils::target_addrs::first_socket_addr(&self.target)
    }

    /// Test for BREACH vulnerability
    pub async fn test(&self) -> Result<BreachTestResult> {
        if let Some(protocol) = self.starttls {
            tracing::debug!(event_name = "vulnerability.breach.skipped", starttls = %protocol, "BREACH not tested on a STARTTLS service");
            return Ok(BreachTestResult::not_applicable_to_starttls(
                &protocol.to_string(),
            ));
        }
        // V11 fix: each sub-test returns an Option so the caller can distinguish
        // "probe completed and observed X" from "probe could not run". A single
        // TCP/TLS failure previously collapsed to `false` in every axis, making
        // an unreachable server report as "not vulnerable" (a false negative for
        // compliance dashboards).
        let compression = self.test_http_compression().await?;
        let dynamic = self.test_dynamic_content().await?;
        let sensitive = self.test_sensitive_data_reflection().await?;

        Ok(BreachTestResult::from_probe_results(
            compression,
            dynamic,
            sensitive,
        ))
    }

    /// Test if HTTP compression is enabled. Returns `None` when the probe could
    /// not complete (TCP/TLS error, empty response) — the caller treats this as
    /// inconclusive rather than "compression disabled".
    async fn test_http_compression(&self) -> Result<Option<bool>> {
        self.test_http_compression_addr(self.probe_addr()?).await
    }

    async fn test_http_compression_addr(&self, addr: std::net::SocketAddr) -> Result<Option<bool>> {
        // First establish TLS connection
        let stream =
            match crate::utils::network::connect_with_timeout(addr, TLS_HANDSHAKE_TIMEOUT, None)
                .await
            {
                Ok(s) => s,
                Err(error) => return Ok(probe_incomplete("compression", "connect", &error)),
            };

        let std_stream =
            crate::utils::network::into_blocking_std_stream(stream, TLS_HANDSHAKE_TIMEOUT)?;

        let (hostname, use_sni) = crate::utils::network::openssl_hostname_and_sni(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );
        let request_headers = self.request_headers.clone();
        await_blocking_task(crate::utils::task::spawn_blocking_with_current_span(
            move || -> Result<Option<bool>> {
                use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
                use std::io::Write;

                // Certificate validity is irrelevant to whether the server enables HTTP
                // response compression; a verifying connector would fail the handshake
                // on bad-cert hosts and leave BREACH undetectable.
                let mut builder = SslConnector::builder(SslMethod::tls())?;
                builder.set_verify(SslVerifyMode::NONE);
                crate::utils::legacy_openssl::accept_legacy_servers(&mut builder)?;
                let connector = builder.build();

                match connector
                    .configure()?
                    .use_server_name_indication(use_sni)
                    .connect(&hostname, std_stream)
                {
                    Ok(mut ssl_stream) => {
                        // Send HTTP request with Accept-Encoding header
                        let request = format!(
                            "GET / HTTP/1.1\r\n\
                         Host: {}\r\n\
                         Accept-Encoding: gzip, deflate, br, zstd\r\n\
                         {}\
                         Connection: close\r\n\
                         \r\n",
                            hostname, request_headers
                        );

                        ssl_stream.write_all(request.as_bytes())?;

                        // Read as much of the HTTP response as is available so a
                        // fragmented header block does not get misclassified.
                        let mut buffer = vec![0u8; 8192];
                        let n = Self::read_http_response(&mut ssl_stream, &mut buffer)?;

                        if n > 0 {
                            let bytes = &buffer[..n];
                            let response = String::from_utf8_lossy(bytes);
                            // Check for Content-Encoding header
                            Ok(Some(http_analysis::has_compressed_body(&response)))
                        } else {
                            Ok(probe_incomplete(
                                "compression",
                                "empty_response",
                                &"no HTTP response bytes",
                            ))
                        }
                    }
                    Err(error) => Ok(probe_incomplete("compression", "handshake", &error)),
                }
            },
        ))
        .await
    }

    /// Test if server reflects user input (dynamic content)
    async fn test_dynamic_content(&self) -> Result<Option<bool>> {
        self.test_dynamic_content_addr(self.probe_addr()?).await
    }

    async fn test_dynamic_content_addr(&self, addr: std::net::SocketAddr) -> Result<Option<bool>> {
        let stream =
            match crate::utils::network::connect_with_timeout(addr, TLS_HANDSHAKE_TIMEOUT, None)
                .await
            {
                Ok(s) => s,
                Err(error) => return Ok(probe_incomplete("dynamic_content", "connect", &error)),
            };

        let std_stream =
            crate::utils::network::into_blocking_std_stream(stream, TLS_HANDSHAKE_TIMEOUT)?;

        let (hostname, use_sni) = crate::utils::network::openssl_hostname_and_sni(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );
        let request_headers = self.request_headers.clone();
        await_blocking_task(crate::utils::task::spawn_blocking_with_current_span(
            move || {
                use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
                // Certificate validity is irrelevant to HTTP response compression; a
                // verifying connector would leave BREACH undetectable on bad-cert hosts.
                let mut builder = SslConnector::builder(SslMethod::tls())?;
                builder.set_verify(SslVerifyMode::NONE);
                crate::utils::legacy_openssl::accept_legacy_servers(&mut builder)?;
                let connector = builder.build();

                match connector
                    .configure()?
                    .use_server_name_indication(use_sni)
                    .connect(&hostname, std_stream)
                {
                    Ok(mut ssl_stream) => {
                        use std::io::Write;

                        // Send request with unique marker in query string
                        // The body is read as text, so ask for it uncompressed
                        // (compression is the separate probe's concern).
                        let marker = "BREACH_TEST_MARKER_12345";
                        let request = format!(
                            "GET /?test={} HTTP/1.1\r\n\
                         Host: {}\r\n\
                         Accept-Encoding: identity\r\n\
                         {}\
                         Connection: close\r\n\
                         \r\n",
                            marker, hostname, request_headers
                        );

                        ssl_stream.write_all(request.as_bytes())?;

                        // Read as much of the HTTP response as is available so a
                        // fragmented body does not get misclassified.
                        let mut buffer = vec![0u8; BREACH_HTTP_RESPONSE_LIMIT];
                        let n = Self::read_http_response(&mut ssl_stream, &mut buffer)?;

                        if n > 0 {
                            let bytes = &buffer[..n];
                            let response = String::from_utf8_lossy(bytes);
                            Ok(http_analysis::classify_dynamic_content_response(
                                &response, marker,
                            ))
                        } else {
                            Ok(probe_incomplete(
                                "dynamic_content",
                                "empty_response",
                                &"no HTTP response bytes",
                            ))
                        }
                    }
                    Err(error) => Ok(probe_incomplete("dynamic_content", "handshake", &error)),
                }
            },
        ))
        .await
    }

    /// Test if sensitive data might be reflected in responses
    async fn test_sensitive_data_reflection(&self) -> Result<Option<bool>> {
        self.test_sensitive_data_reflection_addr(self.probe_addr()?)
            .await
    }

    async fn test_sensitive_data_reflection_addr(
        &self,
        addr: std::net::SocketAddr,
    ) -> Result<Option<bool>> {
        let stream =
            match crate::utils::network::connect_with_timeout(addr, TLS_HANDSHAKE_TIMEOUT, None)
                .await
            {
                Ok(s) => s,
                Err(error) => {
                    return Ok(probe_incomplete("sensitive_reflection", "connect", &error));
                }
            };

        let std_stream =
            crate::utils::network::into_blocking_std_stream(stream, TLS_HANDSHAKE_TIMEOUT)?;

        let (hostname, use_sni) = crate::utils::network::openssl_hostname_and_sni(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );
        let request_headers = self.request_headers.clone();
        await_blocking_task(crate::utils::task::spawn_blocking_with_current_span(
            move || -> Result<Option<bool>> {
                use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
                use std::io::Write;

                // Certificate validity is irrelevant to whether the server enables HTTP
                // response compression; a verifying connector would fail the handshake
                // on bad-cert hosts and leave BREACH undetectable.
                let mut builder = SslConnector::builder(SslMethod::tls())?;
                builder.set_verify(SslVerifyMode::NONE);
                crate::utils::legacy_openssl::accept_legacy_servers(&mut builder)?;
                let connector = builder.build();

                match connector
                    .configure()?
                    .use_server_name_indication(use_sni)
                    .connect(&hostname, std_stream)
                {
                    Ok(mut ssl_stream) => {
                        // Send request with Cookie header; the body is read as
                        // text, so ask for it uncompressed.
                        let request = format!(
                            "GET / HTTP/1.1\r\n\
                         Host: {}\r\n\
                         Cookie: sessionid=test123; csrftoken=abc456\r\n\
                         Accept-Encoding: identity\r\n\
                         {}\
                         Connection: close\r\n\
                         \r\n",
                            hostname, request_headers
                        );

                        ssl_stream.write_all(request.as_bytes())?;

                        // Read as much of the HTTP response as is available so a
                        // fragmented body does not get misclassified.
                        let mut buffer = vec![0u8; BREACH_HTTP_RESPONSE_LIMIT];
                        let n = Self::read_http_response(&mut ssl_stream, &mut buffer)?;

                        if n > 0 {
                            let bytes = &buffer[..n];
                            let response = String::from_utf8_lossy(bytes);
                            Ok(http_analysis::classify_sensitive_response(&response))
                        } else {
                            Ok(probe_incomplete(
                                "sensitive_reflection",
                                "empty_response",
                                &"no HTTP response bytes",
                            ))
                        }
                    }
                    Err(error) => Ok(probe_incomplete(
                        "sensitive_reflection",
                        "handshake",
                        &error,
                    )),
                }
            },
        ))
        .await
    }

    fn read_http_response(
        reader: &mut impl std::io::Read,
        buffer: &mut [u8],
    ) -> std::io::Result<usize> {
        use std::io::ErrorKind;

        let mut total = 0;
        while total < buffer.len() {
            match reader.read(&mut buffer[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(err)
                    if total == 0
                        && matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) =>
                {
                    return Ok(0);
                }
                Err(err)
                    if total > 0
                        && matches!(
                            err.kind(),
                            ErrorKind::TimedOut
                                | ErrorKind::WouldBlock
                                | ErrorKind::UnexpectedEof
                                | ErrorKind::ConnectionReset
                        ) =>
                {
                    break;
                }
                Err(err) => return Err(err),
            }
        }

        Ok(total)
    }
}

/// Log why a BREACH probe could not complete; its axis is then inconclusive.
fn probe_incomplete(
    probe: &'static str,
    stage: &'static str,
    error: &dyn std::fmt::Display,
) -> Option<bool> {
    #[rustfmt::skip]
    tracing::warn!(event_name = "vulnerability.breach.probe_incomplete", probe, stage, error = %error, outcome = "inconclusive", "BREACH probe could not complete");
    None
}

fn blocking_task_error(error: tokio::task::JoinError) -> crate::TlsError {
    crate::TlsError::Other(format!("BREACH test blocking task failed: {error}"))
}

#[cfg_attr(coverage_nightly, inline(never))]
async fn await_blocking_task<T: Send + 'static>(
    task: tokio::task::JoinHandle<Result<T>>,
) -> Result<T> {
    match task.await {
        Ok(result) => result,
        Err(error) => Err(blocking_task_error(error)),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::vulnerabilities::test_support::localhost_target;
    use openssl::ssl::{SslAcceptor, SslConnector, SslMethod, SslStream, SslVerifyMode};
    use std::net::TcpStream as StdTcpStream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::{Duration, sleep};
    use tokio_rustls::TlsAcceptor;

    fn openssl_pair(
        serve: impl FnOnce(SslStream<StdTcpStream>) + Send + 'static,
    ) -> (SslStream<StdTcpStream>, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let certificate = openssl::x509::X509::from_pem(cert.cert.pem().as_bytes()).unwrap();
        let private_key =
            openssl::pkey::PKey::private_key_from_pem(cert.signing_key.serialize_pem().as_bytes())
                .unwrap();
        let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
        acceptor.set_certificate(&certificate).unwrap();
        acceptor.set_private_key(&private_key).unwrap();
        acceptor.check_private_key().unwrap();
        let acceptor = acceptor.build();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            serve(acceptor.accept(stream).unwrap());
        });

        let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
        connector.set_verify(SslVerifyMode::NONE);
        let stream = StdTcpStream::connect(address).unwrap();
        let client = connector
            .build()
            .configure()
            .unwrap()
            .connect("localhost", stream)
            .unwrap();
        (client, server)
    }

    async fn spawn_fragmented_https_server() -> u16 {
        let _ = crate::utils::rustls_provider::install_default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = rustls_pki_types::CertificateDer::from(cert.cert.der().as_ref().to_vec());
        let key_der = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let key = rustls_pki_types::PrivateKeyDer::Pkcs8(key_der);

        let config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key)
            .unwrap();
        let acceptor = TlsAcceptor::from(std::sync::Arc::new(config));

        tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await
                && let Ok(mut tls_stream) = acceptor.accept(stream).await
            {
                let mut request = [0u8; 4096];
                let _ = tls_stream.read(&mut request).await;
                let _ = tls_stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Encoding: g")
                    .await;
                sleep(Duration::from_millis(50)).await;
                let _ = tls_stream
                    .write_all(b"zip\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = tls_stream.shutdown().await;
            }
        });

        port
    }

    async fn spawn_tls_rejecting_server(connections: usize) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..connections {
                if let Ok((stream, _)) = listener.accept().await {
                    drop(stream);
                }
            }
        });
        address
    }

    async fn spawn_breach_response_server(responses: Vec<&'static [u8]>) -> u16 {
        let _ = crate::utils::rustls_provider::install_default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = rustls_pki_types::CertificateDer::from(cert.cert.der().as_ref().to_vec());
        let key_der = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let key = rustls_pki_types::PrivateKeyDer::Pkcs8(key_der);
        let config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key)
            .unwrap();
        let acceptor = TlsAcceptor::from(std::sync::Arc::new(config));

        tokio::spawn(async move {
            for response in responses {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let Ok(mut tls_stream) = acceptor.accept(stream).await else {
                    return;
                };
                let mut request = [0u8; 4096];
                if tls_stream.read(&mut request).await.is_err() {
                    return;
                }
                if tls_stream.write_all(response).await.is_err() {
                    return;
                }
                let _ = tls_stream.shutdown().await;
            }
        });

        port
    }

    #[test]
    fn test_detect_sensitive_patterns_is_case_insensitive() {
        assert!(http_analysis::detect_sensitive_patterns(
            r#"<input NAME="CSRFToken" value="abc">"#
        ));
        assert!(http_analysis::detect_sensitive_patterns(
            "HTTP/1.1 200 OK\r\nX-API-Key: abc\r\n\r\n"
        ));
        assert!(http_analysis::detect_sensitive_patterns(
            r#"<form><input Name='SessionId' value='abc'></form>"#
        ));
        assert!(http_analysis::detect_sensitive_patterns(
            "https://example.test/callback?Access_Token=abc"
        ));
    }

    #[test]
    fn test_detect_sensitive_patterns_ignores_header_names_in_body_text() {
        let response =
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nDocs mention Set-Cookie: here";
        assert!(!http_analysis::detect_sensitive_patterns(response));
    }

    #[test]
    fn test_http_analysis_covers_cookie_header_and_invalid_header_values() {
        assert!(http_analysis::detect_sensitive_patterns(
            "HTTP/1.1 200 OK\r\nSet-Cookie: session=secret\r\n\r\n"
        ));
        assert!(!http_analysis::is_compressed_encoding_header(
            "X-Content-Encoding: gzip"
        ));
        assert_eq!(
            http_analysis::classify_dynamic_content_response("HTTP/1.1 invalid status", "marker"),
            None
        );
    }

    #[test]
    fn test_compression_header_requires_exact_encoding_token() {
        assert!(http_analysis::is_compressed_encoding_header(
            "Content-Encoding: gzip, br"
        ));
        assert!(http_analysis::is_compressed_encoding_header(
            "content-Encoding: gzip"
        ));
        assert!(!http_analysis::is_compressed_encoding_header(
            "Content-Encoding: bravo"
        ));
    }

    #[test]
    fn starttls_service_is_not_probed_with_http() {
        let target = localhost_target(1);
        let rt = tokio::runtime::Runtime::new().expect("runtime");
        let result = rt.block_on(async {
            BreachTester::new(target)
                .with_starttls(Some(crate::starttls::StarttlsProtocol::SMTP))
                .test()
                .await
                .expect("probe should not error")
        });
        assert!(!result.vulnerable && !result.potential_exposure);
        assert!(result.inconclusive);
        assert!(
            result.details.starts_with("BREACH not tested") && result.details.contains("STARTTLS"),
            "{}",
            result.details
        );
    }

    #[test]
    fn test_breach_inconclusive_when_probes_fail() {
        // V11 regression: an unreachable server must not be classified as
        // confirmed-not-vulnerable. Probe failures on all three axes surface
        // via `inconclusive=true`.
        let target = localhost_target(1);

        let rt = tokio::runtime::Runtime::new().expect("runtime");
        let result = rt.block_on(async {
            BreachTester::new(target)
                .test()
                .await
                .expect("probe should not error")
        });
        assert!(!result.vulnerable);
        assert!(
            result.inconclusive,
            "unreachable target must yield inconclusive BREACH verdict; got details={}",
            result.details
        );
    }

    struct ScriptedReader(std::collections::VecDeque<std::io::Result<Vec<u8>>>);

    impl std::io::Read for ScriptedReader {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let Some(result) = self.0.pop_front() else {
                return Ok(0);
            };
            let bytes = result?;
            buffer[..bytes.len()].copy_from_slice(&bytes);
            Ok(bytes.len())
        }
    }

    #[test]
    fn test_read_http_response_handles_timeout_partial_eof_and_fatal_error() {
        use std::io::{Error, ErrorKind};

        let mut buffer = [0; 8];
        let mut initial_timeout = ScriptedReader([Err(Error::from(ErrorKind::TimedOut))].into());
        assert_eq!(
            BreachTester::read_http_response(&mut initial_timeout, &mut buffer).unwrap(),
            0
        );

        let mut partial_then_eof = ScriptedReader(
            [
                Ok(b"data".to_vec()),
                Err(Error::from(ErrorKind::UnexpectedEof)),
            ]
            .into(),
        );
        assert_eq!(
            BreachTester::read_http_response(&mut partial_then_eof, &mut buffer).unwrap(),
            4
        );
        assert_eq!(&buffer[..4], b"data");

        let mut partial_then_close = ScriptedReader([Ok(b"ab".to_vec())].into());
        assert_eq!(
            BreachTester::read_http_response(&mut partial_then_close, &mut buffer).unwrap(),
            2
        );
        assert_eq!(&buffer[..2], b"ab");

        let mut fatal_error =
            ScriptedReader([Err(Error::from(ErrorKind::PermissionDenied))].into());
        assert_eq!(
            BreachTester::read_http_response(&mut fatal_error, &mut buffer)
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
    }

    #[tokio::test]
    async fn test_blocking_task_error_preserves_join_failure_context() {
        // Same result type as the production probes, so this exercises their
        // compiled copy of the join-error path.
        let task = tokio::spawn(std::future::pending::<Result<Option<bool>>>());
        task.abort();
        let error = await_blocking_task(task)
            .await
            .expect_err("aborted task should fail to join");
        assert!(
            error
                .to_string()
                .contains("BREACH test blocking task failed")
        );
    }

    #[test]
    fn test_dynamic_content_response_requires_http_status() {
        assert_eq!(
            http_analysis::classify_dynamic_content_response("not http", "marker"),
            None
        );
        assert_eq!(
            http_analysis::classify_dynamic_content_response(
                "HTTP/1.1 404 Not Found\r\n\r\n",
                "marker"
            ),
            Some(false)
        );
        assert_eq!(
            http_analysis::classify_dynamic_content_response(
                "HTTP/1.1 200 OK\r\n\r\nmarker",
                "marker"
            ),
            Some(true)
        );
    }

    #[test]
    fn test_dynamic_content_detects_marker_after_legacy_short_read_limit() {
        let marker = "BREACH_TEST_MARKER_12345";
        let response = format!("HTTP/1.1 200 OK\r\n\r\n{}{}", "a".repeat(20_000), marker);

        assert_eq!(
            http_analysis::classify_dynamic_content_response(&response, marker),
            Some(true)
        );
    }

    #[test]
    fn test_sensitive_patterns_detect_token_after_legacy_short_read_limit() {
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{}<input name=\"csrf\" value=\"abc\">",
            "a".repeat(20_000)
        );

        assert!(http_analysis::detect_sensitive_patterns(&response));
    }

    #[tokio::test]
    async fn test_http_compression_reads_fragmented_header_block() {
        let port = spawn_fragmented_https_server().await;
        let target = localhost_target(port);

        let tester = BreachTester::new(target);
        let compression = tester
            .test_http_compression()
            .await
            .expect("compression probe should not error");

        assert_eq!(compression, Some(true));
    }

    #[tokio::test]
    async fn test_breach_axes_return_inconclusive_on_tls_handshake_failure() {
        let address = spawn_tls_rejecting_server(3).await;
        let tester = BreachTester::new(localhost_target(address.port()));

        assert_eq!(
            tester.test_http_compression_addr(address).await.unwrap(),
            None
        );
        assert_eq!(
            tester.test_dynamic_content_addr(address).await.unwrap(),
            None
        );
        assert_eq!(
            tester
                .test_sensitive_data_reflection_addr(address)
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn incomplete_probes_log_their_stage_and_error() {
        let address = spawn_tls_rejecting_server(1).await;
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        let tester = BreachTester::new(localhost_target(address.port()));
        let (logs, guard) = crate::test_tracing::capture_json_logs();

        assert_eq!(
            tester.test_dynamic_content_addr(address).await.unwrap(),
            None
        );
        assert_eq!(
            tester
                .test_sensitive_data_reflection_addr(closed_addr)
                .await
                .unwrap(),
            None
        );

        drop(guard);
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = logs
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .filter(|event: &serde_json::Value| {
                event["fields"]["event_name"] == "vulnerability.breach.probe_incomplete"
            })
            .collect();
        assert_eq!(events.len(), 2, "{logs}");
        for (event, probe, stage) in [
            (&events[0], "dynamic_content", "handshake"),
            (&events[1], "sensitive_reflection", "connect"),
        ] {
            assert_eq!(event["level"], "WARN", "{event}");
            assert_eq!(event["fields"]["probe"], probe, "{event}");
            assert_eq!(event["fields"]["stage"], stage, "{event}");
            assert_eq!(event["fields"]["outcome"], "inconclusive", "{event}");
            assert!(event["fields"]["error"].as_str().is_some(), "{event}");
        }
    }

    #[tokio::test]
    async fn test_all_breach_axes_classify_loopback_responses() {
        let port = spawn_breach_response_server(vec![
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 24\r\n\r\nBREACH_TEST_MARKER_12345",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 38\r\n\r\n<input name=\"csrf\" value=\"sample\">",
        ])
        .await;

        let result = BreachTester::new(localhost_target(port))
            .test()
            .await
            .expect("loopback BREACH probes should complete");

        assert!(
            !result.vulnerable,
            "BREACH prerequisites are potential exposure, not proof of exploitability"
        );
        assert!(!result.inconclusive);
        assert!(result.compression_enabled);
        assert!(result.dynamic_content);
        assert!(result.sensitive_data_reflection);
        assert!(result.potential_exposure, "{}", result.details);
    }

    #[tokio::test]
    async fn test_breach_probes_send_configured_http_options() {
        let _ = crate::utils::rustls_provider::install_default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = rustls_pki_types::CertificateDer::from(cert.cert.der().as_ref().to_vec());
        let key_der = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert_der],
                rustls_pki_types::PrivateKeyDer::Pkcs8(key_der),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(std::sync::Arc::new(config));
        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            for _ in 0..3 {
                let (stream, _) = listener.accept().await.unwrap();
                let mut tls_stream = acceptor.accept(stream).await.unwrap();
                let mut request = [0u8; 4096];
                let length = tls_stream.read(&mut request).await.unwrap();
                requests.push(String::from_utf8_lossy(&request[..length]).to_string());
                tls_stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n",
                    )
                    .await
                    .unwrap();
                let _ = tls_stream.shutdown().await;
            }
            requests
        });

        let headers = vec![
            ("X-Probe".to_string(), "one".to_string()),
            ("Authorization".to_string(), "Basic dTpw".to_string()),
            ("X-Injected".to_string(), "a\r\nEvil: 1".to_string()),
        ];
        BreachTester::new(localhost_target(port))
            .with_http_request_options(Some("cipherrun-test"), &headers)
            .test()
            .await
            .expect("loopback BREACH probes should complete");

        let requests = server.await.unwrap();
        assert_eq!(requests.len(), 3);
        for request in requests {
            assert!(
                request.contains("User-Agent: cipherrun-test\r\n"),
                "{request}"
            );
            assert!(!request.contains("Mozilla/5.0"), "{request}");
            assert!(request.contains("X-Probe: one\r\n"), "{request}");
            assert!(
                request.contains("Authorization: Basic dTpw\r\n"),
                "{request}"
            );
            assert!(!request.contains("Evil"), "{request}");
            assert!(request.ends_with("Connection: close\r\n\r\n"), "{request}");
        }
    }

    #[test]
    fn probes_default_to_the_header_checks_browser_user_agent() {
        // Akamai answers a bare "Mozilla/5.0" with a 403 page or stalls it,
        // so BREACH sends the same browser User-Agent as the header check.
        let expected = format!(
            "User-Agent: {}\r\n",
            crate::utils::sneaky::SneakyConfig::new(false).user_agent()
        );
        let target = localhost_target(443);
        assert_eq!(BreachTester::new(target.clone()).request_headers, expected);
        assert_eq!(
            BreachTester::new(target)
                .with_http_request_options(None, &[])
                .request_headers,
            expected
        );
    }

    #[test]
    fn test_compressed_reflection_bodies_are_inconclusive_not_negative() {
        let marker = "BREACH_TEST_MARKER_12345";
        let gzip = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n\u{1f}\u{8b}opaque";
        assert_eq!(
            http_analysis::classify_dynamic_content_response(gzip, marker),
            None
        );
        assert_eq!(http_analysis::classify_sensitive_response(gzip), None);
        assert_eq!(
            http_analysis::classify_sensitive_response(
                "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nSet-Cookie: s=1\r\n\r\nopaque"
            ),
            Some(true)
        );
        assert_eq!(
            http_analysis::classify_sensitive_response("HTTP/1.1 200 OK\r\n\r\nplain"),
            Some(false)
        );
        // Body text that looks like a header does not count.
        assert!(!http_analysis::has_compressed_body(
            "HTTP/1.1 200 OK\r\n\r\nContent-Encoding: gzip"
        ));
    }

    #[tokio::test]
    async fn test_reflection_probes_read_uncompressed_bodies_of_compressing_servers() {
        let _ = crate::utils::rustls_provider::install_default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = rustls_pki_types::CertificateDer::from(cert.cert.der().as_ref().to_vec());
        let key_der = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert_der],
                rustls_pki_types::PrivateKeyDer::Pkcs8(key_der),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(std::sync::Arc::new(config));
        // Compresses whenever the client allows it, like real servers, but
        // only with zstd (as some CDNs prefer zstd/br): the marker and token
        // are then only visible uncompressed.
        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            for _ in 0..3 {
                let (stream, _) = listener.accept().await.unwrap();
                let mut tls_stream = acceptor.accept(stream).await.unwrap();
                let mut request = [0u8; 4096];
                let length = tls_stream.read(&mut request).await.unwrap();
                let request = String::from_utf8_lossy(&request[..length]).to_string();
                let body = format!(
                    "<input name=\"csrf_token\" value=\"s3cr3t\">{}",
                    request.lines().next().unwrap_or_default()
                );
                let response = if request.contains("zstd") {
                    "HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\nContent-Length: 4\r\n\r\n\u{28}\u{b5}xx".to_string()
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                };
                tls_stream.write_all(response.as_bytes()).await.unwrap();
                let _ = tls_stream.shutdown().await;
                requests.push(request);
            }
            requests
        });

        let result = BreachTester::new(localhost_target(port))
            .test()
            .await
            .expect("loopback BREACH probes should complete");

        let requests = server.await.unwrap();
        assert!(requests[0].contains("Accept-Encoding: gzip, deflate, br, zstd\r\n"));
        assert!(requests[1].contains("Accept-Encoding: identity\r\n"));
        assert!(requests[2].contains("Accept-Encoding: identity\r\n"));
        assert!(result.compression_enabled);
        assert!(result.dynamic_content, "{}", result.details);
        assert!(result.sensitive_data_reflection, "{}", result.details);
        assert!(result.potential_exposure, "{}", result.details);
    }

    #[tokio::test]
    async fn test_breach_probes_send_sni_override_as_sni_and_host() {
        let _ = crate::utils::rustls_provider::install_default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = rustls_pki_types::CertificateDer::from(cert.cert.der().as_ref().to_vec());
        let key_der = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let config = std::sync::Arc::new(
            crate::utils::rustls_provider::test_config::server_builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert_der],
                    rustls_pki_types::PrivateKeyDer::Pkcs8(key_der),
                )
                .unwrap(),
        );
        let server = tokio::spawn(async move {
            let mut seen = Vec::new();
            for _ in 0..3 {
                let (stream, _) = listener.accept().await.unwrap();
                let start = tokio_rustls::LazyConfigAcceptor::new(
                    rustls::server::Acceptor::default(),
                    stream,
                )
                .await
                .unwrap();
                let sni = start.client_hello().server_name().map(str::to_string);
                let mut tls_stream = start.into_stream(config.clone()).await.unwrap();
                let mut request = [0u8; 4096];
                let length = tls_stream.read(&mut request).await.unwrap();
                seen.push((sni, String::from_utf8_lossy(&request[..length]).to_string()));
                tls_stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
                let _ = tls_stream.shutdown().await;
            }
            seen
        });

        BreachTester::new(localhost_target(port))
            .with_sni(Some("vhost.sni.test".to_string()))
            .test()
            .await
            .expect("loopback BREACH probes should complete");

        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 3);
        for (sni, request) in seen {
            assert_eq!(sni.as_deref(), Some("vhost.sni.test"), "{request}");
            assert!(request.contains("Host: vhost.sni.test\r\n"), "{request}");
        }
    }

    #[tokio::test]
    async fn test_empty_http_responses_remain_inconclusive() {
        let port = spawn_breach_response_server(vec![b"", b"", b""]).await;
        let result = BreachTester::new(localhost_target(port))
            .test()
            .await
            .expect("empty loopback responses should produce an inconclusive result");

        assert!(result.inconclusive);
        assert!(!result.vulnerable);
    }

    #[tokio::test]
    async fn legacy_only_servers_are_probed_for_compression() {
        let acceptor = crate::vulnerabilities::test_support::legacy_cipher_acceptor(
            openssl::ssl::SslVersion::TLS1,
            "AECDH-AES128-SHA",
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for socket in listener.incoming().take(3).flatten() {
                let Ok(mut tls) = acceptor.accept(socket) else {
                    continue;
                };
                let mut request = [0u8; 4096];
                if std::io::Read::read(&mut tls, &mut request).is_ok() {
                    let response =
                        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n";
                    drop(std::io::Write::write_all(&mut tls, response));
                    drop(tls.shutdown());
                }
            }
        });

        let result = BreachTester::new(localhost_target(port))
            .test()
            .await
            .expect("legacy-only server should be probed");

        assert!(result.compression_enabled, "{}", result.details);
    }

    #[tokio::test]
    async fn test_tls_handshake_failures_remain_inconclusive() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener
            .local_addr()
            .expect("listener should have an address")
            .port();
        let peer = tokio::spawn(async move {
            for _ in 0..3 {
                let (stream, _) = listener.accept().await.expect("probe should connect");
                drop(stream);
            }
        });

        let result = BreachTester::new(localhost_target(port))
            .test()
            .await
            .expect("TLS handshake failures should be inconclusive probe results");
        peer.await.expect("mock peer should finish");

        assert!(result.inconclusive);
        assert!(!result.vulnerable);
    }

    #[test]
    fn read_http_response_returns_zero_when_first_read_times_out() {
        let (mut client, server) = openssl_pair(|_server| {
            std::thread::sleep(std::time::Duration::from_millis(100));
        });
        client
            .get_mut()
            .set_read_timeout(Some(std::time::Duration::from_millis(20)))
            .unwrap();

        let mut buffer = [0; 32];
        let read = BreachTester::read_http_response(&mut client, &mut buffer).unwrap();

        server.join().unwrap();
        assert_eq!(read, 0);
    }

    /// Arms the read timeout only once the first bytes have arrived, so the
    /// test does not depend on when loopback delivers them (on Linux, Nagle
    /// and delayed ACKs can hold the response past a short timeout).
    struct TimeoutAfterFirstRead(SslStream<StdTcpStream>);

    impl std::io::Read for TimeoutAfterFirstRead {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let read = std::io::Read::read(&mut self.0, buf)?;
            let timeout = Some(std::time::Duration::from_millis(20));
            self.0.get_mut().set_read_timeout(timeout)?;
            Ok(read)
        }
    }

    #[test]
    fn read_http_response_keeps_partial_data_when_later_read_times_out() {
        let (client_done, server_release) = std::sync::mpsc::channel();
        let (client, server) = openssl_pair(move |mut server| {
            use std::io::Write;
            server.write_all(b"HTTP/1.1 200 OK\r\n").unwrap();
            server.flush().unwrap();
            // Hold the connection open until the client has timed out, so
            // its second read can only end in a timeout, never in EOF.
            server_release.recv().unwrap();
        });
        let mut client = TimeoutAfterFirstRead(client);

        let mut buffer = [0; 64];
        let read = BreachTester::read_http_response(&mut client, &mut buffer).unwrap();

        client_done.send(()).unwrap();
        server.join().unwrap();
        assert_eq!(&buffer[..read], b"HTTP/1.1 200 OK\r\n");
    }
}
