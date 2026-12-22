// Network probing for POODLE vulnerability detection
//
// Handles TLS connection establishment, sending malformed records,
// and capturing server responses for oracle analysis.

use crate::Result;
use crate::constants::{CONTENT_TYPE_ALERT, TLS_HANDSHAKE_TIMEOUT};
use crate::utils::network::Target;
use crate::utils::{VulnSslConfig, test_vuln_ssl_connection_outcome};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, timeout};

use super::record_builder;
use super::zero_length::{ZeroLengthReaction, ZeroLengthSuites};
use super::{MalformedRecordType, ServerResponse};

/// Per-scan connection parameters every POODLE probe honours.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct ProbeOptions<'a> {
    pub(super) starttls: Option<crate::starttls::StarttlsProtocol>,
    pub(super) starttls_hostname: Option<&'a str>,
    pub(super) starttls_server_mode: bool,
    /// SNI override (`--sni-name`); `None` derives it from the target hostname.
    pub(super) sni_hostname: Option<&'a str>,
}

/// Network boundary for POODLE probing. Keeping these operations behind one
/// seam lets the detector's decision paths run against deterministic responses.
#[async_trait::async_trait]
pub(super) trait ProbeBackend: Send + Sync {
    async fn ssl3_supported(
        &self,
        target: &Target,
        options: ProbeOptions<'_>,
    ) -> Result<Option<bool>>;

    async fn cbc_connection_outcome(
        &self,
        target: &Target,
        options: ProbeOptions<'_>,
    ) -> Result<Option<bool>>;

    async fn supports_cbc_ciphers(
        &self,
        target: &Target,
        options: ProbeOptions<'_>,
    ) -> Result<Option<bool>>;

    async fn send_malformed_record(
        &self,
        target: &Target,
        record_type: MalformedRecordType,
        options: ProbeOptions<'_>,
    ) -> Result<ServerResponse>;

    async fn measure_response_time(
        &self,
        target: &Target,
        record_type: MalformedRecordType,
        options: ProbeOptions<'_>,
    ) -> Result<f64>;

    /// Send one encrypted zero-length CBC record (CVE-2019-1559 probe);
    /// `Ok(None)` when none of `suites` could be negotiated.
    async fn zero_length_record_reaction(
        &self,
        target: &Target,
        valid_padding: bool,
        suites: ZeroLengthSuites,
        options: ProbeOptions<'_>,
    ) -> Result<Option<ZeroLengthReaction>>;
}

pub(super) struct NetworkProbeBackend;

#[async_trait::async_trait]
impl ProbeBackend for NetworkProbeBackend {
    async fn ssl3_supported(
        &self,
        target: &Target,
        options: ProbeOptions<'_>,
    ) -> Result<Option<bool>> {
        let protocol = crate::protocols::ProtocolTester::new(target.clone())
            .with_connect_timeout(Duration::from_secs(5))
            .with_read_timeout(Duration::from_secs(5))
            .with_starttls(options.starttls)
            .with_starttls_server_mode(options.starttls_server_mode)
            .with_starttls_hostname(options.starttls_hostname.map(str::to_owned))
            .with_sni(options.sni_hostname.map(str::to_owned))
            .test_protocol(crate::protocols::Protocol::SSLv3)
            .await?;

        Ok(if protocol.supported {
            Some(true)
        } else if protocol.inconclusive {
            None
        } else {
            Some(false)
        })
    }

    async fn cbc_connection_outcome(
        &self,
        target: &Target,
        options: ProbeOptions<'_>,
    ) -> Result<Option<bool>> {
        test_vuln_ssl_connection_outcome(
            target,
            VulnSslConfig::tls10_with_ciphers("AES128-SHA:AES256-SHA:DES-CBC3-SHA")
                .with_starttls(options.starttls)
                .with_starttls_hostname(options.starttls_hostname.map(str::to_owned))
                .with_starttls_server_mode(options.starttls_server_mode)
                .with_sni(options.sni_hostname.map(str::to_owned)),
        )
        .await
    }

    async fn supports_cbc_ciphers(
        &self,
        target: &Target,
        options: ProbeOptions<'_>,
    ) -> Result<Option<bool>> {
        supports_cbc_ciphers(target, options).await
    }

    async fn send_malformed_record(
        &self,
        target: &Target,
        record_type: MalformedRecordType,
        options: ProbeOptions<'_>,
    ) -> Result<ServerResponse> {
        send_malformed_record(target, record_type, options).await
    }

    async fn measure_response_time(
        &self,
        target: &Target,
        record_type: MalformedRecordType,
        options: ProbeOptions<'_>,
    ) -> Result<f64> {
        measure_response_time(target, record_type, options).await
    }

    async fn zero_length_record_reaction(
        &self,
        target: &Target,
        valid_padding: bool,
        suites: ZeroLengthSuites,
        options: ProbeOptions<'_>,
    ) -> Result<Option<ZeroLengthReaction>> {
        let window = super::zero_length::CLOSE_WINDOW;
        super::zero_length::zero_length_record_reaction(
            target,
            valid_padding,
            suites,
            options,
            window,
        )
        .await
    }
}

/// Scan a response buffer for a TLS Alert record and return the alert description byte.
///
/// After sending a malformed record, the response buffer may contain leftover handshake
/// messages from the previous read (e.g., tail of a certificate chain), so we cannot
/// assume the alert starts at offset 0.
#[cfg_attr(coverage_nightly, inline(never))]
fn find_alert_description(response: &[u8], n: usize) -> Result<Option<u8>> {
    let response = response
        .get(..n)
        .ok_or_else(|| crate::TlsError::ParseError {
            message: "POODLE response read length exceeded buffer".to_string(),
        })?;
    let mut i = 0usize;
    while i < response.len() {
        let header_end = i + 5;
        let Some(header) = response
            .get(i..header_end)
            .and_then(|header| <&[u8; 5]>::try_from(header).ok())
        else {
            break;
        };
        let record_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if header[0] == CONTENT_TYPE_ALERT {
            if record_len != 2 {
                return Err(crate::TlsError::ParseError {
                    message: "Malformed TLS alert record length".to_string(),
                });
            }
            let record_end = header_end + record_len;
            if record_end > response.len() {
                return Err(crate::TlsError::ParseError {
                    message: "Truncated TLS alert record".to_string(),
                });
            }
            return Ok(response.get(header_end + 1).copied()); // level at i+5, description at i+6
        }
        let next = header_end + record_len;
        if next > response.len() {
            break;
        }
        i = next;
    }

    if response.first() == Some(&CONTENT_TYPE_ALERT) {
        return Err(crate::TlsError::ParseError {
            message: "Truncated TLS alert record".to_string(),
        });
    }

    Ok(None)
}

/// Check if server supports CBC cipher suites
pub(super) async fn supports_cbc_ciphers(
    target: &Target,
    options: ProbeOptions<'_>,
) -> Result<Option<bool>> {
    use crate::vulnerabilities::cipher_probe::{
        CBC_SUITES, CipherProbeOptions, CipherProbeStatus, probe_any_suite,
    };
    // Raw wire-ID probe: an OpenSSL handshake cannot offer 3DES and reported
    // 3DES-only servers as not supporting CBC.
    let status = probe_any_suite(
        target,
        CBC_SUITES,
        &[
            crate::protocols::Protocol::TLS12,
            crate::protocols::Protocol::TLS11,
            crate::protocols::Protocol::TLS10,
        ],
        CipherProbeOptions {
            starttls: options.starttls,
            sni_override: options.sni_hostname,
            starttls_hostname: options.starttls_hostname,
            starttls_server_mode: options.starttls_server_mode,
        },
    )
    .await;
    Ok(match status {
        CipherProbeStatus::Supported => Some(true),
        CipherProbeStatus::NotSupported => Some(false),
        CipherProbeStatus::Inconclusive => None,
    })
}

/// Send a malformed TLS record for oracle detection
#[cfg_attr(coverage_nightly, inline(never))]
pub(super) async fn send_malformed_record(
    target: &Target,
    record_type: MalformedRecordType,
    options: ProbeOptions<'_>,
) -> Result<ServerResponse> {
    let addr = target
        .socket_addrs()
        .first()
        .copied()
        .ok_or(crate::TlsError::NoSocketAddresses)?;
    let starttls_host = options
        .starttls_hostname
        .unwrap_or(target.hostname.as_str());
    match crate::utils::network::connect_with_starttls(
        addr,
        TLS_HANDSHAKE_TIMEOUT,
        options.starttls,
        starttls_host,
        options.starttls_server_mode,
    )
    .await
    {
        Ok(mut stream) => {
            // Send ClientHello
            let client_hello = record_builder::build_client_hello_cbc(
                crate::utils::network::sni_hostname_for_target(
                    &target.hostname,
                    options.sni_hostname,
                )
                .as_deref(),
            )?;
            stream.write_all(&client_hello).await?;

            // V5 fix: read until ServerHelloDone. Previously a single `stream.read`
            // captured only the first TCP segment; large certificate chains
            // (RSA-4096 or multi-SAN certs) can span several records so the
            // malformed-record write happened while bytes were still in flight,
            // polluting the subsequent response-time measurement.
            let mut buffer = vec![0u8; 32768];
            let bytes_read = super::super::handshake_read::read_until_server_hello_done(
                &mut stream,
                &mut buffer,
                Duration::from_secs(3),
            )
            .await;

            if bytes_read == 0 {
                return Ok(ServerResponse {
                    connection_accepted: false,
                    alert_type: None,
                    response_time_ms: 0.0,
                });
            }

            // Send crafted malformed record based on type — start timer here, after
            // TCP connect and TLS handshake overhead, so response_time_ms only measures
            // the server's reaction to the malformed record (relevant for Sleeping POODLE).
            let malformed = record_builder::build_malformed_record(record_type);
            let start_time = Instant::now();
            stream.write_all(&malformed).await?;

            // Try to read the full response so a fragmented alert record does
            // not get misclassified as absent.
            let mut response = vec![0u8; 1024];
            let bytes_read = super::PoodleTester::read_response_bytes(
                &mut stream,
                &mut response,
                Duration::from_secs(2),
            )
            .await?;
            let alert_type = if bytes_read > 0 {
                find_alert_description(&response, bytes_read)?
            } else {
                None
            };

            Ok(ServerResponse {
                connection_accepted: true,
                alert_type,
                response_time_ms: start_time.elapsed().as_secs_f64() * 1000.0,
            })
        }
        _ => Ok(ServerResponse {
            connection_accepted: false,
            alert_type: None,
            response_time_ms: 0.0,
        }),
    }
}

impl<'a> super::PoodleTester<'a> {
    #[cfg_attr(coverage_nightly, inline(never))]
    async fn read_response_bytes(
        stream: &mut (impl AsyncRead + Unpin),
        buffer: &mut [u8],
        read_timeout: Duration,
    ) -> std::io::Result<usize> {
        use std::io::ErrorKind;

        let mut total = 0;
        while total < buffer.len() {
            match timeout(read_timeout, stream.read(&mut buffer[total..])).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => total += n,
                Ok(Err(err))
                    if total == 0
                        && matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) =>
                {
                    return Ok(0);
                }
                Ok(Err(err))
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
                Ok(Err(err)) => return Err(err),
                Err(_) if total > 0 => break,
                Err(_) => return Ok(0),
            }
        }

        Ok(total)
    }
}

/// Measure response time for a specific record type
pub(super) async fn measure_response_time(
    target: &Target,
    record_type: MalformedRecordType,
    options: ProbeOptions<'_>,
) -> Result<f64> {
    let response = send_malformed_record(target, record_type, options).await?;
    Ok(response.response_time_ms)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf};
    use tokio::net::TcpListener;
    use tokio::time::{Duration, sleep};

    /// Replays scripted reads through one reader type; an empty chunk is an
    /// orderly EOF and an exhausted script stalls forever (a silent peer).
    struct ScriptedReader(VecDeque<io::Result<Vec<u8>>>);

    impl AsyncRead for ScriptedReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.0.pop_front() {
                Some(Ok(bytes)) => {
                    let length = bytes.len().min(buffer.remaining());
                    buffer.put_slice(&bytes[..length]);
                    Poll::Ready(Ok(()))
                }
                Some(Err(error)) => Poll::Ready(Err(error)),
                None => Poll::Pending,
            }
        }
    }

    #[test]
    fn test_find_alert_description_rejects_truncated_alert() {
        let response = [CONTENT_TYPE_ALERT, 0x03, 0x03, 0x00, 0x02, 0x02];
        let err = find_alert_description(&response, response.len())
            .expect_err("truncated alert should fail");
        assert!(err.to_string().contains("Truncated TLS alert record"));
    }

    #[test]
    fn find_alert_description_rejects_alert_header_shorter_than_record_header() {
        let response = [CONTENT_TYPE_ALERT, 0x03, 0x03];

        let error = find_alert_description(&response, response.len())
            .expect_err("an incomplete TLS alert header should fail");

        assert!(error.to_string().contains("Truncated TLS alert record"));
    }

    #[test]
    fn find_alert_description_rejects_truncated_alert_after_handshake_record() {
        let response = [
            0x16,
            0x03,
            0x03,
            0x00,
            0x00,
            CONTENT_TYPE_ALERT,
            0x03,
            0x03,
            0x00,
            0x02,
            0x02,
        ];

        let error = find_alert_description(&response, response.len())
            .expect_err("truncated alert following another record should fail");

        assert!(error.to_string().contains("Truncated TLS alert record"));
    }

    #[test]
    fn test_find_alert_description_parses_alert() {
        let response = [CONTENT_TYPE_ALERT, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46];
        assert_eq!(
            find_alert_description(&response, response.len()).expect("alert should parse"),
            Some(0x46)
        );
    }

    #[test]
    fn test_find_alert_description_rejects_malformed_length() {
        let response = [CONTENT_TYPE_ALERT, 0x03, 0x03, 0x00, 0x03, 0x02, 0x46];
        let err = find_alert_description(&response, response.len())
            .expect_err("malformed alert length should fail");
        assert!(
            err.to_string()
                .contains("Malformed TLS alert record length")
        );
    }

    #[test]
    fn test_find_alert_description_accepts_following_record() {
        let response = [
            CONTENT_TYPE_ALERT,
            0x03,
            0x03,
            0x00,
            0x02,
            0x02,
            0x46,
            0x16,
            0x03,
            0x03,
            0x00,
            0x00,
        ];
        assert_eq!(
            find_alert_description(&response, response.len()).expect("alert should parse"),
            Some(0x46)
        );
    }

    #[test]
    fn test_find_alert_description_skips_zero_length_record_before_alert() {
        let response = [
            0x16,
            0x03,
            0x03,
            0x00,
            0x00, // zero-length handshake record
            CONTENT_TYPE_ALERT,
            0x03,
            0x03,
            0x00,
            0x02,
            0x02,
            0x46,
        ];
        assert_eq!(
            find_alert_description(&response, response.len()).expect("alert should parse"),
            Some(0x46)
        );
    }

    #[test]
    fn find_alert_description_rejects_read_lengths_beyond_the_buffer() {
        let error = find_alert_description(&[0x16, 0x03], 3)
            .expect_err("read length beyond the response buffer should fail");

        assert!(
            error
                .to_string()
                .contains("POODLE response read length exceeded buffer")
        );
    }

    #[test]
    fn find_alert_description_ignores_truncated_non_alert_records() {
        let response = [0x16, 0x03, 0x03, 0x00, 0x10, 0x01, 0x00];

        assert_eq!(
            find_alert_description(&response, response.len())
                .expect("a truncated non-alert record is not an alert"),
            None
        );
    }

    #[test]
    fn find_alert_description_ignores_incomplete_non_alert_header() {
        let response = [0x16, 0x03, 0x03];

        assert_eq!(
            find_alert_description(&response, response.len())
                .expect("an incomplete non-alert record should be ignored"),
            None
        );
    }

    #[tokio::test]
    async fn malformed_record_probe_reports_missing_socket_addresses() {
        let target = Target {
            hostname: "localhost".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        };

        let error = send_malformed_record(
            &target,
            MalformedRecordType::ValidMacOnly,
            ProbeOptions::default(),
        )
        .await
        .expect_err("a target without socket addresses should fail");

        assert!(error.to_string().contains("No socket addresses"));

        let backend = NetworkProbeBackend;
        let error = backend
            .send_malformed_record(
                &target,
                MalformedRecordType::ValidMacOnly,
                ProbeOptions::default(),
            )
            .await
            .expect_err("the backend should preserve missing-address errors");
        assert!(error.to_string().contains("No socket addresses"));

        let error = backend
            .measure_response_time(
                &target,
                MalformedRecordType::ValidMacOnly,
                ProbeOptions::default(),
            )
            .await
            .expect_err("the backend should preserve probe errors");
        assert!(error.to_string().contains("No socket addresses"));
    }

    #[tokio::test]
    async fn test_read_response_bytes_handles_fragmented_alert_record() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await.unwrap();
            let alert = [CONTENT_TYPE_ALERT, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46];
            let _ = socket.write_all(&alert[..3]).await;
            sleep(Duration::from_millis(50)).await;
            let _ = socket.write_all(&alert[3..]).await;
        });

        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        stream.write_all(b"hello").await.unwrap();

        let mut response = [0u8; 32];
        let n = super::super::PoodleTester::read_response_bytes(
            &mut stream,
            &mut response,
            Duration::from_secs(2),
        )
        .await
        .expect("read should succeed");
        assert_eq!(n, 7);
        assert_eq!(
            find_alert_description(&response, n).expect("alert should parse"),
            Some(0x46)
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn response_reader_returns_zero_for_timeout_or_would_block_before_data() {
        for kind in [io::ErrorKind::TimedOut, io::ErrorKind::WouldBlock] {
            let mut reader = ScriptedReader(VecDeque::from([Err(io::Error::from(kind))]));
            let mut buffer = [0; 8];

            let count = super::super::PoodleTester::read_response_bytes(
                &mut reader,
                &mut buffer,
                Duration::from_millis(10),
            )
            .await
            .expect("recoverable initial read errors should be treated as no response");

            assert_eq!(count, 0, "{kind:?}");
        }

        let mut reader = ScriptedReader(VecDeque::new());
        let mut buffer = [0; 8];
        let count = super::super::PoodleTester::read_response_bytes(
            &mut reader,
            &mut buffer,
            Duration::from_millis(1),
        )
        .await
        .expect("an initial read timeout should be treated as no response");
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn response_reader_keeps_partial_data_after_recoverable_errors() {
        for kind in [
            io::ErrorKind::TimedOut,
            io::ErrorKind::WouldBlock,
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::ConnectionReset,
        ] {
            let mut reader = ScriptedReader(VecDeque::from([
                Ok(b"alert".to_vec()),
                Err(io::Error::from(kind)),
            ]));
            let mut buffer = [0; 8];

            let count = super::super::PoodleTester::read_response_bytes(
                &mut reader,
                &mut buffer,
                Duration::from_millis(10),
            )
            .await
            .expect("recoverable errors after data should preserve the response");

            assert_eq!(&buffer[..count], b"alert", "{kind:?}");
        }

        let mut reader = ScriptedReader(VecDeque::from([Ok(b"alert".to_vec())]));
        let mut buffer = [0; 8];
        let count = super::super::PoodleTester::read_response_bytes(
            &mut reader,
            &mut buffer,
            Duration::from_millis(1),
        )
        .await
        .expect("a timeout after data should preserve the partial response");
        assert_eq!(&buffer[..count], b"alert");
    }

    #[tokio::test]
    async fn response_reader_stops_at_orderly_peer_close() {
        let mut reader = ScriptedReader(VecDeque::from([Ok(b"alert".to_vec()), Ok(Vec::new())]));
        let mut buffer = [0; 8];

        let count = super::super::PoodleTester::read_response_bytes(
            &mut reader,
            &mut buffer,
            Duration::from_millis(10),
        )
        .await
        .expect("an orderly close after data should preserve the response");

        assert_eq!(&buffer[..count], b"alert");
    }

    #[tokio::test]
    async fn response_reader_propagates_unexpected_io_errors() {
        let mut reader = ScriptedReader(VecDeque::from([Err(io::Error::from(
            io::ErrorKind::PermissionDenied,
        ))]));
        let mut buffer = [0; 8];

        let error = super::super::PoodleTester::read_response_bytes(
            &mut reader,
            &mut buffer,
            Duration::from_millis(10),
        )
        .await
        .expect_err("unexpected I/O errors should remain observable");

        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn cbc_support_probe_maps_alerts_to_unsupported_and_closed_port_to_unknown() {
        // A server that rejects every CBC ClientHello (one per protocol) with a
        // handshake_failure alert does not support CBC.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut header = [0; 5];
                socket.read_exact(&mut header).await.unwrap();
                let mut client_hello =
                    vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
                socket.read_exact(&mut client_hello).await.unwrap();
                socket
                    .write_all(&[CONTENT_TYPE_ALERT, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
                    .await
                    .unwrap();
            }
        });
        let target =
            Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()]).unwrap();
        assert_eq!(
            supports_cbc_ciphers(&target, ProbeOptions::default())
                .await
                .unwrap(),
            Some(false)
        );
        server.await.unwrap();

        // A server that answers with a ServerHello accepted a CBC suite.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut header = [0; 5];
            socket.read_exact(&mut header).await.unwrap();
            let mut client_hello = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
            socket.read_exact(&mut client_hello).await.unwrap();
            // ServerHello body: version, random, empty session id, 0x000a, null compression.
            let mut body = vec![0x03, 0x03];
            body.extend_from_slice(&[0; 32]);
            body.extend_from_slice(&[0x00, 0x00, 0x0a, 0x00]);
            let mut record = vec![0x16, 0x03, 0x03, 0x00, (body.len() + 4) as u8, 0x02, 0x00];
            record.extend_from_slice(&(body.len() as u16).to_be_bytes());
            record.extend_from_slice(&body);
            socket.write_all(&record).await.unwrap();
        });
        let target =
            Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()]).unwrap();
        assert_eq!(
            supports_cbc_ciphers(&target, ProbeOptions::default())
                .await
                .unwrap(),
            Some(true)
        );
        server.await.unwrap();

        // No listener: the probe cannot tell, so CBC support stays unknown.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let closed = Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .unwrap();
        assert_eq!(
            supports_cbc_ciphers(&closed, ProbeOptions::default())
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn malformed_record_probe_reports_closed_port_without_a_tls_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let target = Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .unwrap();

        let response = send_malformed_record(
            &target,
            MalformedRecordType::ValidMacOnly,
            ProbeOptions::default(),
        )
        .await
        .unwrap();

        assert!(!response.connection_accepted);
        assert_eq!(response.alert_type, None);
        assert_eq!(response.response_time_ms, 0.0);
        assert_eq!(
            measure_response_time(
                &target,
                MalformedRecordType::ValidMacOnly,
                ProbeOptions::default(),
            )
            .await
            .unwrap(),
            0.0
        );
    }

    #[tokio::test]
    async fn malformed_record_probe_sends_record_and_classifies_server_alert() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut header = [0; 5];
            socket.read_exact(&mut header).await.unwrap();
            let client_hello_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
            let mut client_hello = vec![0; client_hello_len];
            socket.read_exact(&mut client_hello).await.unwrap();

            // A complete ServerHelloDone lets the probe send its malformed record.
            socket
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x0e, 0x00, 0x00, 0x00])
                .await
                .unwrap();
            socket.read_exact(&mut header).await.unwrap();
            let malformed_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
            let mut malformed_record = vec![0; malformed_len];
            socket.read_exact(&mut malformed_record).await.unwrap();
            socket
                .write_all(&[CONTENT_TYPE_ALERT, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46])
                .await
                .unwrap();
        });
        let target =
            Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()]).unwrap();

        let response = send_malformed_record(
            &target,
            MalformedRecordType::ValidMacOnly,
            ProbeOptions::default(),
        )
        .await
        .unwrap();
        server.await.unwrap();

        assert!(response.connection_accepted);
        assert_eq!(response.alert_type, Some(0x46));
        assert!(response.response_time_ms.is_finite());
    }

    #[tokio::test]
    async fn malformed_record_probe_reports_no_alert_after_server_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut header = [0; 5];
            socket.read_exact(&mut header).await.unwrap();
            let client_hello_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
            let mut client_hello = vec![0; client_hello_len];
            socket.read_exact(&mut client_hello).await.unwrap();

            socket
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x0e, 0x00, 0x00, 0x00])
                .await
                .unwrap();
            socket.read_exact(&mut header).await.unwrap();
            let malformed_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
            let mut malformed_record = vec![0; malformed_len];
            socket.read_exact(&mut malformed_record).await.unwrap();
        });
        let target =
            Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()]).unwrap();

        let response = send_malformed_record(
            &target,
            MalformedRecordType::ValidMacOnly,
            ProbeOptions::default(),
        )
        .await
        .expect("closed peer response should be classified");
        server.await.unwrap();

        assert!(response.connection_accepted);
        assert_eq!(response.alert_type, None);
    }

    #[tokio::test]
    async fn malformed_record_probe_reports_peer_close_before_server_hello_done() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut header = [0; 5];
            socket.read_exact(&mut header).await.unwrap();
            let client_hello_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
            let mut client_hello = vec![0; client_hello_len];
            socket.read_exact(&mut client_hello).await.unwrap();
        });
        let target =
            Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()]).unwrap();

        let response = send_malformed_record(
            &target,
            MalformedRecordType::ValidMacOnly,
            ProbeOptions::default(),
        )
        .await
        .unwrap();
        server.await.unwrap();

        assert!(!response.connection_accepted);
        assert_eq!(response.alert_type, None);
        assert_eq!(response.response_time_ms, 0.0);
    }

    #[tokio::test]
    async fn malformed_record_probe_sends_sni_override_or_target_hostname() {
        use crate::vulnerabilities::test_support::{sni_capture_target, spawn_sni_capture};

        let (addr, captured) = spawn_sni_capture().await;
        let response = send_malformed_record(
            &sni_capture_target(addr),
            MalformedRecordType::ValidMacOnly,
            ProbeOptions {
                sni_hostname: Some("vhost.example.test"),
                ..ProbeOptions::default()
            },
        )
        .await
        .expect("probe should complete");
        assert_eq!(
            captured
                .await
                .expect("capture task should finish")
                .as_deref(),
            Some("vhost.example.test")
        );
        assert!(!response.connection_accepted);

        let (addr, captured) = spawn_sni_capture().await;
        send_malformed_record(
            &sni_capture_target(addr),
            MalformedRecordType::ValidMacOnly,
            ProbeOptions::default(),
        )
        .await
        .expect("probe should complete");
        assert_eq!(
            captured
                .await
                .expect("capture task should finish")
                .as_deref(),
            Some("localhost")
        );
    }

    #[tokio::test]
    async fn cbc_probes_send_sni_override() {
        use crate::vulnerabilities::test_support::{sni_capture_target, spawn_sni_capture};

        let options = ProbeOptions {
            sni_hostname: Some("vhost.example.test"),
            ..ProbeOptions::default()
        };
        let (addr, captured) = spawn_sni_capture().await;
        let outcome = NetworkProbeBackend
            .cbc_connection_outcome(&sni_capture_target(addr), options)
            .await
            .expect("probe should complete");
        assert_eq!(
            captured
                .await
                .expect("capture task should finish")
                .as_deref(),
            Some("vhost.example.test")
        );
        assert_eq!(outcome, None, "a dropped connection is inconclusive");

        let (addr, captured) = spawn_sni_capture().await;
        supports_cbc_ciphers(&sni_capture_target(addr), options)
            .await
            .expect("probe should complete");
        assert_eq!(
            captured
                .await
                .expect("capture task should finish")
                .as_deref(),
            Some("vhost.example.test")
        );
    }
}
