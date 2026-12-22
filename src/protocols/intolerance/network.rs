use super::IntoleranceTester;
use crate::Result;
use crate::constants::{ALERT_LEVEL_FATAL, BUFFER_SIZE_MAX_TLS_RECORD, CONTENT_TYPE_ALERT};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

/// What became of one probe ClientHello.
#[derive(Debug)]
pub(super) enum HelloReply {
    /// The hello was written on an established connection: the server's
    /// answer, or the read failure (close, reset or silence) it ended in.
    Delivered(Result<Vec<u8>>),
    /// The server never saw the hello: the connection was refused or timed
    /// out, the STARTTLS upgrade failed or the hello could not be written.
    Undelivered(crate::TlsError),
}

impl HelloReply {
    pub(super) fn into_result(self) -> Result<Vec<u8>> {
        match self {
            Self::Delivered(response) => response,
            Self::Undelivered(error) => Err(error),
        }
    }
}

impl IntoleranceTester {
    /// Open a probe connection positioned at the start of the TLS handshake,
    /// negotiating STARTTLS first when the target is a plaintext-first service.
    pub(super) async fn connect_probe_stream(
        &self,
        addr: std::net::SocketAddr,
    ) -> Result<tokio::net::TcpStream> {
        crate::utils::network::connect_with_starttls_target(
            addr,
            self.connect_timeout,
            self.starttls,
            &self.target,
            self.starttls_hostname.as_deref(),
            self.starttls_server_mode,
        )
        .await
    }

    /// Send one probe ClientHello and return the server's answer; a hello
    /// that never reached the server is reported as its transport error.
    pub(super) async fn send_client_hello(&self, client_hello: &[u8]) -> Result<Vec<u8>> {
        self.deliver_client_hello(client_hello).await.into_result()
    }

    /// Send one probe ClientHello, telling a hello the server never received
    /// (no connection, failed STARTTLS upgrade, failed write) apart from the
    /// server's answer to a delivered one.
    pub(super) async fn deliver_client_hello(&self, client_hello: &[u8]) -> HelloReply {
        match self.open_and_send(client_hello).await {
            Ok(stream) => HelloReply::Delivered(self.read_hello_response(stream).await),
            Err(error) => HelloReply::Undelivered(error),
        }
    }

    async fn open_and_send(&self, client_hello: &[u8]) -> Result<tokio::net::TcpStream> {
        let addr = self
            .target
            .socket_addrs()
            .first()
            .copied()
            .ok_or(crate::TlsError::NoSocketAddresses)?;

        let mut stream = self.connect_probe_stream(addr).await?;
        stream.write_all(client_hello).await?;
        stream.flush().await?;
        Ok(stream)
    }

    async fn read_hello_response(&self, mut reader: tokio::net::TcpStream) -> Result<Vec<u8>> {
        use crate::TlsError;

        let mut response = vec![0u8; BUFFER_SIZE_MAX_TLS_RECORD];
        let mut total = 0usize;
        loop {
            if total >= response.len() {
                break;
            }
            let n = match timeout(self.read_timeout, reader.read(&mut response[total..])).await {
                Ok(Ok(n)) => n,
                Ok(Err(source))
                    if total > 0
                        && matches!(
                            source.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                                | std::io::ErrorKind::BrokenPipe
                                | std::io::ErrorKind::UnexpectedEof
                        ) =>
                {
                    break;
                }
                Ok(Err(source)) => return Err(TlsError::IoError { source }),
                Err(_) if total == 0 => {
                    return Err(TlsError::Timeout {
                        duration: Some(self.read_timeout),
                    });
                }
                Err(_) => break,
            };
            if n == 0 {
                break;
            }
            total += n;
        }

        if total == 0 {
            return Err(TlsError::IoError {
                source: std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "peer closed before sending a TLS response",
                ),
            });
        }

        response.truncate(total);
        Ok(response)
    }

    pub(super) async fn send_and_read_alert(&self, client_hello: &[u8]) -> Result<Option<u8>> {
        match self.send_client_hello(client_hello).await {
            Ok(response) => {
                if response.first() == Some(&CONTENT_TYPE_ALERT) {
                    if response.len() < 7 {
                        return Err(crate::TlsError::ParseError {
                            message: "Truncated TLS alert record".to_string(),
                        });
                    }

                    // The seven-byte minimum above guarantees the complete TLS
                    // record header is available before reading its length.
                    let alert_record_len = u16::from_be_bytes([response[3], response[4]]) as usize;
                    if alert_record_len != 2 {
                        return Err(crate::TlsError::ParseError {
                            message: format!(
                                "Malformed TLS alert record length: {}",
                                alert_record_len
                            ),
                        });
                    }

                    if response.len() != 5 + alert_record_len {
                        return Err(crate::TlsError::ParseError {
                            message: "TLS alert record length does not match buffer length"
                                .to_string(),
                        });
                    }
                }

                if response.first() == Some(&CONTENT_TYPE_ALERT)
                    && response.get(5) == Some(&ALERT_LEVEL_FATAL)
                {
                    Ok(response.get(6).copied())
                } else {
                    Ok(None)
                }
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::network::Target;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn network_probes_report_missing_socket_addresses() {
        let tester = IntoleranceTester::new(Target {
            hostname: "example.test".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        });

        assert!(matches!(
            tester.send_client_hello(&[0x01]).await,
            Err(crate::TlsError::NoSocketAddresses)
        ));
    }

    #[tokio::test]
    async fn send_client_hello_returns_partial_response_after_peer_closes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local address should exist");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("client should connect");
            let mut hello = [0; 1];
            tokio::io::AsyncReadExt::read_exact(&mut socket, &mut hello)
                .await
                .expect("client hello should arrive");
            socket
                .write_all(&[0x16, 0x03, 0x03])
                .await
                .expect("partial TLS response should be sent");
            socket
                .shutdown()
                .await
                .expect("server write side should close");
        });

        let target = Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("target should build");
        let response = IntoleranceTester::new(target)
            .send_client_hello(&[0x01])
            .await
            .expect("partial response should be returned on EOF");
        server.await.expect("server task should complete");
        assert_eq!(response, [0x16, 0x03, 0x03]);
    }

    #[tokio::test]
    async fn send_client_hello_negotiates_starttls_before_the_client_hello() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local address should exist");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("client should connect");
            let mut ssl_request = [0; 8];
            tokio::io::AsyncReadExt::read_exact(&mut socket, &mut ssl_request)
                .await
                .expect("PostgreSQL SSLRequest should arrive");
            assert_eq!(ssl_request, [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]);
            socket
                .write_all(b"S")
                .await
                .expect("SSL acceptance should be sent");
            let mut hello = [0; 1];
            tokio::io::AsyncReadExt::read_exact(&mut socket, &mut hello)
                .await
                .expect("client hello should follow the STARTTLS upgrade");
            assert_eq!(hello, [0x16]);
            socket
                .write_all(&[0x15, 0x03, 0x03])
                .await
                .expect("TLS response should be sent");
            socket
                .shutdown()
                .await
                .expect("server write side should close");
        });

        let target = Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("target should build");
        let response = IntoleranceTester::new(target)
            .with_starttls(Some(crate::starttls::StarttlsProtocol::POSTGRES), None)
            .with_starttls_server_mode(false)
            .send_client_hello(&[0x16, 0x03, 0x01])
            .await
            .expect("TLS response should follow the STARTTLS upgrade");
        server.await.expect("server task should complete");
        assert_eq!(response, [0x15, 0x03, 0x03]);
    }

    #[tokio::test]
    async fn send_client_hello_reports_timeout_without_response_bytes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local address should exist");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("client should connect");
            let mut hello = [0; 1];
            tokio::io::AsyncReadExt::read_exact(&mut socket, &mut hello)
                .await
                .expect("client hello should arrive");
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let target = Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("target should build");
        let mut tester = IntoleranceTester::new(target);
        tester.read_timeout = Duration::from_millis(10);
        assert!(matches!(
            tester.send_client_hello(&[0x01]).await,
            Err(crate::TlsError::Timeout { .. })
        ));
        server.abort();
    }

    #[tokio::test]
    async fn send_client_hello_reports_eof_when_peer_closes_without_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local address should exist");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("client should connect");
            let mut hello = [0; 1];
            tokio::io::AsyncReadExt::read_exact(&mut socket, &mut hello)
                .await
                .expect("client hello should arrive");
            socket
                .shutdown()
                .await
                .expect("server write side should close");
        });

        let target = Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("target should build");
        let error = IntoleranceTester::new(target)
            .send_client_hello(&[0x01])
            .await
            .expect_err("empty response should be reported as premature EOF");
        server.await.expect("server task should complete");

        assert!(matches!(
            error,
            crate::TlsError::IoError { source }
                if source.kind() == std::io::ErrorKind::UnexpectedEof
        ));
    }

    #[tokio::test]
    async fn send_client_hello_keeps_partial_data_when_response_times_out() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local address should exist");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("client should connect");
            let mut hello = [0; 1];
            tokio::io::AsyncReadExt::read_exact(&mut socket, &mut hello)
                .await
                .expect("client hello should arrive");
            socket
                .write_all(&[0x16])
                .await
                .expect("partial response should be sent");
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let target = Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("target should build");
        let mut tester = IntoleranceTester::new(target);
        tester.read_timeout = Duration::from_millis(10);
        assert_eq!(
            tester
                .send_client_hello(&[0x01])
                .await
                .expect("partial bytes should survive response timeout"),
            [0x16]
        );
        server.abort();
    }

    #[tokio::test]
    async fn send_client_hello_stops_at_its_bounded_response_buffer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local address should exist");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("client should connect");
            let mut hello = [0; 1];
            tokio::io::AsyncReadExt::read_exact(&mut socket, &mut hello)
                .await
                .expect("client hello should arrive");
            socket
                .write_all(&vec![0x16; 70 * 1024])
                .await
                .expect("large response should be sent");
            socket
                .shutdown()
                .await
                .expect("server write side should close");
        });

        let target = Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("target should build");
        let response = IntoleranceTester::new(target)
            .send_client_hello(&[0x01])
            .await
            .expect("bounded response should be returned");
        server.await.expect("server task should complete");
        assert_eq!(response.len(), crate::constants::BUFFER_SIZE_MAX_TLS_RECORD);
    }

    #[cfg_attr(windows, ignore = "TCP reset semantics differ on Windows")]
    #[tokio::test]
    async fn test_send_and_read_alert_rejects_truncated_alert() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket
                    .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02])
                    .await;
            }
        });

        let target = Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("target should build");
        let tester = IntoleranceTester::new(target).with_sni(Some("example.test".to_string()));

        let client_hello = tester
            .build_invalid_sni_client_hello(
                crate::protocols::intolerance::client_hello::HelloProfile::Tls12,
            )
            .expect("hello should build");
        let err = tester
            .send_and_read_alert(&client_hello)
            .await
            .expect_err("truncated alert should fail");
        assert!(err.to_string().contains("Truncated TLS alert record"));
    }

    #[cfg_attr(windows, ignore = "TCP reset semantics differ on Windows")]
    #[tokio::test]
    async fn test_send_and_read_alert_rejects_malformed_alert_length() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket
                    .write_all(&[0x15, 0x03, 0x03, 0x00, 0x03, 0x02, 0x46])
                    .await;
            }
        });

        let target = Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("target should build");
        let tester = IntoleranceTester::new(target).with_sni(Some("example.test".to_string()));

        let client_hello = tester
            .build_invalid_sni_client_hello(
                crate::protocols::intolerance::client_hello::HelloProfile::Tls12,
            )
            .expect("hello should build");
        let err = tester
            .send_and_read_alert(&client_hello)
            .await
            .expect_err("malformed alert length should fail");
        assert!(
            err.to_string()
                .contains("Malformed TLS alert record length")
        );
    }

    #[cfg_attr(windows, ignore = "TCP reset semantics differ on Windows")]
    #[tokio::test]
    async fn test_send_and_read_alert_rejects_trailing_bytes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket
                    .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46, 0x00])
                    .await;
            }
        });

        let target = Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("target should build");
        let tester = IntoleranceTester::new(target).with_sni(Some("example.test".to_string()));

        let client_hello = tester
            .build_invalid_sni_client_hello(
                crate::protocols::intolerance::client_hello::HelloProfile::Tls12,
            )
            .expect("hello should build");
        let err = tester
            .send_and_read_alert(&client_hello)
            .await
            .expect_err("alert with trailing bytes should fail");
        assert!(
            err.to_string()
                .contains("TLS alert record length does not match buffer length")
        );
    }

    #[tokio::test]
    async fn test_send_and_read_alert_handles_fragmented_alert() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");

        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = vec![0u8; 256];
                let _ = socket.read(&mut buf).await;
                socket
                    .write_all(&[0x15, 0x03, 0x03])
                    .await
                    .expect("write alert prefix");
                tokio::time::sleep(Duration::from_millis(20)).await;
                socket
                    .write_all(&[0x00, 0x02, 0x02, 0x46])
                    .await
                    .expect("write alert body");
            }
        });

        let target = Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("target should build");
        let tester = IntoleranceTester::new(target).with_sni(Some("example.test".to_string()));

        let client_hello = tester
            .build_invalid_sni_client_hello(
                crate::protocols::intolerance::client_hello::HelloProfile::Tls12,
            )
            .expect("hello should build");
        let alert = tester
            .send_and_read_alert(&client_hello)
            .await
            .expect("fragmented alert should parse");
        assert_eq!(alert, Some(0x46));
    }

    #[tokio::test]
    async fn test_send_and_read_alert_ignores_non_alert_and_warning_records() {
        for response in [
            vec![0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46],
            vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x46],
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("listener should bind");
            let addr = listener.local_addr().expect("local addr should exist");
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.expect("client should connect");
                let mut hello = [0; 1];
                tokio::io::AsyncReadExt::read_exact(&mut socket, &mut hello)
                    .await
                    .expect("client hello should arrive");
                socket
                    .write_all(&response)
                    .await
                    .expect("TLS response should be sent");
            });

            let target = Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()])
                .expect("target should build");
            let tester = IntoleranceTester::new(target);
            assert_eq!(
                tester
                    .send_and_read_alert(&[0x01])
                    .await
                    .expect("non-fatal response should be ignored"),
                None
            );
            server.await.expect("server task should complete");
        }
    }
}
