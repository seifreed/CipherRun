use super::IntoleranceTester;
use crate::Result;
use crate::constants::BUFFER_SIZE_MAX_TLS_RECORD;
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

    /// Whether the connection was reset (before or after the hello went out).
    pub(super) fn is_reset(&self) -> bool {
        match self {
            Self::Delivered(Err(error)) | Self::Undelivered(error) => {
                crate::utils::backend_pacer::is_connection_reset(error)
            }
            Self::Delivered(Ok(_)) => false,
        }
    }

    /// How this run of the probe ended, for the backend pacer.
    fn run(&self) -> crate::utils::backend_pacer::ProbeRun {
        use crate::utils::backend_pacer::ProbeRun;
        match self {
            _ if self.is_reset() => ProbeRun::Reset,
            Self::Delivered(Ok(_)) => ProbeRun::Answered,
            _ => ProbeRun::Failed,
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
    ///
    /// A reset hello is sent again while the backend throttles this client
    /// (see `crate::utils::backend_pacer`); a reset it keeps is returned.
    pub(super) async fn deliver_client_hello(&self, client_hello: &[u8]) -> HelloReply {
        let Some(addr) = self.target.socket_addrs().first().copied() else {
            return HelloReply::Undelivered(crate::TlsError::NoSocketAddresses);
        };
        let mut runs = crate::utils::backend_pacer::ResetRetry::new(addr);
        loop {
            let reply = match self.open_and_send(addr, client_hello).await {
                Ok(stream) => HelloReply::Delivered(self.read_hello_response(stream).await),
                Err(error) => HelloReply::Undelivered(error),
            };
            if !runs.again(reply.run()) {
                return reply;
            }
        }
    }

    async fn open_and_send(
        &self,
        addr: std::net::SocketAddr,
        client_hello: &[u8],
    ) -> Result<tokio::net::TcpStream> {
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
            if crate::protocols::tls_record::first_flight_complete(&response[..total]) {
                break;
            }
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

    /// A TLS 1.2 first flight: ServerHello and ServerHelloDone, each in its
    /// own record.
    fn tls12_flight() -> Vec<u8> {
        let mut flight = vec![0x16, 0x03, 0x03, 0x00, 0x08, 0x02, 0x00, 0x00, 0x04];
        flight.extend_from_slice(&[0x03, 0x03, 0x00, 0x00]);
        flight.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x0e, 0x00, 0x00, 0x00]);
        flight
    }

    #[tokio::test]
    async fn send_client_hello_returns_once_the_first_flight_is_complete() {
        // A server that waits for the client's next flight after its own is
        // answered at once, not after the read timeout.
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
                .write_all(&tls12_flight())
                .await
                .expect("flight should be sent");
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let target = Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("target should build");
        let mut tester = IntoleranceTester::new(target);
        tester.read_timeout = Duration::from_secs(20);
        let response =
            tokio::time::timeout(Duration::from_secs(5), tester.send_client_hello(&[0x01]))
                .await
                .expect("the complete flight should end the read before the read timeout")
                .expect("the flight is the answer");
        assert_eq!(response, tls12_flight());
        server.abort();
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
}
