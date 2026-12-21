use super::sslv2;
use std::io::ErrorKind;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::timeout;

const SSLV2_MAX_RECORD_WITH_HEADER: usize = 32767 + 2;

pub(super) fn record_buffer() -> Vec<u8> {
    vec![0u8; SSLV2_MAX_RECORD_WITH_HEADER]
}

pub(super) async fn read_complete_sslv2_record<R: AsyncRead + Unpin>(
    stream: &mut R,
    buffer: &mut [u8],
) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buffer.len() {
        let read_result = timeout(Duration::from_secs(3), stream.read(&mut buffer[total..])).await;
        let bytes_read = match read_result {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => n,
            // An idle peer is reported as TimedOut so callers can tell it
            // apart from a clean close (Ok(0)), which is an SSLv2 refusal.
            Ok(Err(err)) if total == 0 && is_empty_read_timeout(err.kind()) => {
                return Err(ErrorKind::TimedOut.into());
            }
            Ok(Err(err)) if total > 0 && is_partial_read_end(err.kind()) => break,
            Ok(Err(err)) => return Err(err),
            Err(_) if total > 0 => break,
            Err(_) => return Err(ErrorKind::TimedOut.into()),
        };

        total += bytes_read;
        if total >= 2 {
            let Some((header_len, _record_len, record_total)) =
                sslv2::record_shape(&buffer[..total])
            else {
                continue;
            };
            if total < header_len {
                continue;
            }
            if record_total > buffer.len() {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidData,
                    "DROWN SSLv2 response length exceeds buffer",
                ));
            }
            if total >= record_total {
                break;
            }
        }
    }

    Ok(total)
}

fn is_empty_read_timeout(kind: ErrorKind) -> bool {
    matches!(kind, ErrorKind::TimedOut | ErrorKind::WouldBlock)
}

fn is_partial_read_end(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::TimedOut
            | ErrorKind::WouldBlock
            | ErrorKind::UnexpectedEof
            | ErrorKind::ConnectionReset
    )
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::AsyncWriteExt;
    use tokio::io::ReadBuf;
    use tokio::net::TcpListener;

    /// Scripted reader driving every branch through one `AsyncRead`
    /// instantiation: chunks and errors are replayed in order, then the
    /// reader either reports EOF or stays pending forever (an idle peer).
    struct ScriptedReader {
        steps: VecDeque<io::Result<Vec<u8>>>,
        pending_when_drained: bool,
    }

    impl ScriptedReader {
        fn new(steps: VecDeque<io::Result<Vec<u8>>>) -> Self {
            Self {
                steps,
                pending_when_drained: false,
            }
        }

        fn pending_after(steps: VecDeque<io::Result<Vec<u8>>>) -> Self {
            Self {
                steps,
                pending_when_drained: true,
            }
        }
    }

    impl AsyncRead for ScriptedReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.steps.pop_front() {
                Some(Ok(bytes)) => {
                    buffer.put_slice(&bytes);
                    Poll::Ready(Ok(()))
                }
                Some(Err(error)) => Poll::Ready(Err(error)),
                None if self.pending_when_drained => Poll::Pending,
                None => Poll::Ready(Ok(())),
            }
        }
    }

    #[test]
    fn record_buffer_has_room_for_the_largest_ssl_v2_record() {
        let buffer = record_buffer();

        assert_eq!(buffer.len(), SSLV2_MAX_RECORD_WITH_HEADER);
        assert!(buffer.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn read_error_classification_distinguishes_empty_and_partial_reads() {
        for kind in [ErrorKind::TimedOut, ErrorKind::WouldBlock] {
            assert!(is_empty_read_timeout(kind));
        }
        assert!(!is_empty_read_timeout(ErrorKind::UnexpectedEof));

        for kind in [
            ErrorKind::TimedOut,
            ErrorKind::WouldBlock,
            ErrorKind::UnexpectedEof,
            ErrorKind::ConnectionReset,
        ] {
            assert!(is_partial_read_end(kind));
        }
        assert!(!is_partial_read_end(ErrorKind::InvalidData));
    }

    #[tokio::test]
    async fn empty_buffer_returns_without_reading() {
        let mut reader = ScriptedReader::new(VecDeque::from([Ok(vec![0x16])]));
        assert_eq!(
            read_complete_sslv2_record(&mut reader, &mut [])
                .await
                .unwrap(),
            0
        );
        assert_eq!(reader.steps.len(), 1);
    }

    async fn read_response(response: &'static [u8]) -> (usize, Vec<u8>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(response).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut buffer = [0; 8];
        let read = read_complete_sslv2_record(&mut stream, &mut buffer)
            .await
            .unwrap();
        server.await.unwrap();
        (read, buffer[..read].to_vec())
    }

    #[tokio::test]
    async fn complete_read_skips_tls_and_keeps_incomplete_sslv2_headers() {
        assert_eq!(
            read_response(&[0x16, 0x03, 0x01]).await,
            (3, vec![0x16, 0x03, 0x01])
        );
        assert_eq!(read_response(&[0x01, 0x00]).await, (2, vec![0x01, 0x00]));
    }

    #[tokio::test]
    async fn complete_read_returns_a_truncated_sslv2_record_after_peer_close() {
        // The header promises five body bytes but the peer closes after one.
        assert_eq!(
            read_response(&[0x80, 0x05, 0x01]).await,
            (3, vec![0x80, 0x05, 0x01])
        );
    }

    #[tokio::test]
    async fn complete_read_stops_at_a_complete_sslv2_record() {
        assert_eq!(
            read_response(&[0x80, 0x01, 0x04]).await,
            (3, vec![0x80, 0x01, 0x04])
        );
    }

    #[tokio::test]
    async fn complete_record_in_one_read_stops_without_waiting_for_more_data() {
        let mut reader = ScriptedReader::new(VecDeque::from([Ok(vec![0x80, 0x01, 0x04])]));
        let mut buffer = [0; 8];

        assert_eq!(
            read_complete_sslv2_record(&mut reader, &mut buffer)
                .await
                .unwrap(),
            3
        );
    }

    #[tokio::test]
    async fn scripted_tls_reply_is_kept_and_oversized_sslv2_record_is_rejected() {
        // A TLS record header has no SSLv2 shape: keep reading until EOF.
        let mut tls = ScriptedReader::new(VecDeque::from([Ok(vec![0x16, 0x03]), Ok(vec![0x01])]));
        let mut buffer = [0; 8];
        assert_eq!(
            read_complete_sslv2_record(&mut tls, &mut buffer)
                .await
                .unwrap(),
            3
        );
        assert_eq!(&buffer[..3], &[0x16, 0x03, 0x01]);

        let mut oversized = ScriptedReader::new(VecDeque::from([Ok(vec![0x80, 0x02])]));
        let error = read_complete_sslv2_record(&mut oversized, &mut [0; 3])
            .await
            .expect_err("record larger than the supplied buffer must be rejected");
        assert_eq!(error.kind(), ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn complete_read_waits_for_the_rest_of_a_split_sslv2_record() {
        let chunks = VecDeque::from([Ok(vec![0x80, 0x04]), Ok(vec![1, 2, 3, 4])]);
        let mut reader = ScriptedReader::new(chunks);
        let mut buffer = [0; 8];

        assert_eq!(
            read_complete_sslv2_record(&mut reader, &mut buffer)
                .await
                .expect("split SSLv2 record should be read completely"),
            6
        );
        assert_eq!(&buffer[..6], &[0x80, 0x04, 1, 2, 3, 4]);
    }

    #[tokio::test]
    async fn incomplete_record_returns_partial_bytes_after_peer_eof() {
        let mut reader = ScriptedReader::new(VecDeque::from([Ok(vec![0x80, 0x03])]));
        let mut buffer = [0; 8];

        assert_eq!(
            read_complete_sslv2_record(&mut reader, &mut buffer)
                .await
                .unwrap(),
            2
        );
    }

    #[tokio::test]
    async fn read_timeout_errors_return_empty_or_partial_data() {
        for kind in [ErrorKind::TimedOut, ErrorKind::WouldBlock] {
            let mut reader = ScriptedReader::new(VecDeque::from([Err(io::Error::from(kind))]));
            let mut buffer = [0; 8];
            assert_eq!(
                read_complete_sslv2_record(&mut reader, &mut buffer)
                    .await
                    .unwrap_err()
                    .kind(),
                ErrorKind::TimedOut
            );
        }

        let mut reader = ScriptedReader::new(VecDeque::from([
            Ok(vec![0x80]),
            Err(io::Error::from(ErrorKind::ConnectionReset)),
        ]));
        let mut buffer = [0; 8];
        assert_eq!(
            read_complete_sslv2_record(&mut reader, &mut buffer)
                .await
                .unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn non_timeout_read_errors_are_propagated() {
        let mut reader = ScriptedReader::new(VecDeque::from([Err(io::Error::from(
            ErrorKind::InvalidData,
        ))]));
        let error = read_complete_sslv2_record(&mut reader, &mut [0; 8])
            .await
            .expect_err("non-recoverable reader errors should propagate");

        assert_eq!(error.kind(), ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn nonrecoverable_errors_after_a_partial_read_are_propagated() {
        let mut reader = ScriptedReader::new(VecDeque::from([
            Ok(vec![0x80]),
            Err(io::Error::from(ErrorKind::InvalidData)),
        ]));
        let error = read_complete_sslv2_record(&mut reader, &mut [0; 8])
            .await
            .expect_err("non-recoverable errors after partial data should propagate");

        assert_eq!(error.kind(), ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn incomplete_long_header_returns_when_buffer_fills() {
        let mut reader = ScriptedReader::new(VecDeque::from([Ok(vec![0x00, 0x03])]));
        let mut buffer = [0; 2];

        assert_eq!(
            read_complete_sslv2_record(&mut reader, &mut buffer)
                .await
                .expect("partial long header should be returned when the buffer is full"),
            2
        );
    }

    #[tokio::test]
    async fn incomplete_three_byte_header_returns_available_prefix_after_eof() {
        let mut reader = ScriptedReader::new(VecDeque::from([Ok(vec![0x00, 0x04])]));
        let mut buffer = [0; 8];

        assert_eq!(
            read_complete_sslv2_record(&mut reader, &mut buffer)
                .await
                .expect("an incomplete short header should return the available prefix"),
            2
        );
        assert_eq!(&buffer[..2], &[0x00, 0x04]);
    }

    #[tokio::test]
    async fn oversized_record_is_rejected_before_buffer_overrun() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(&[0x80, 0x02]).await.unwrap();
        });
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let error = read_complete_sslv2_record(&mut stream, &mut [0; 3])
            .await
            .expect_err("record larger than the supplied buffer must be rejected");

        assert_eq!(error.kind(), ErrorKind::InvalidData);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn empty_and_partial_reads_stop_after_the_read_timeout() {
        for (response, expected) in [(&[][..], None), (&[0x80][..], Some(1))] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
            let (close_tx, close_rx) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                if !response.is_empty() {
                    stream.write_all(response).await.unwrap();
                }
                accepted_tx
                    .send(())
                    .expect("test should observe accepted peer");
                close_rx
                    .await
                    .expect("test should signal after the read timeout");
            });
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            accepted_rx
                .await
                .expect("test server should accept the probe connection");
            let read = read_complete_sslv2_record(&mut stream, &mut [0; 8]).await;
            match expected {
                Some(expected) => assert_eq!(read.unwrap(), expected),
                None => assert_eq!(read.unwrap_err().kind(), ErrorKind::TimedOut),
            }
            close_tx
                .send(())
                .expect("test server should still be waiting for the close signal");
            server.await.unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn idle_read_timeout_is_reported_without_waiting_for_real_time() {
        let read = tokio::spawn(async {
            read_complete_sslv2_record(
                &mut ScriptedReader::pending_after(VecDeque::new()),
                &mut [0; 8],
            )
            .await
        });

        tokio::time::advance(Duration::from_secs(3)).await;

        assert_eq!(read.await.unwrap().unwrap_err().kind(), ErrorKind::TimedOut);
    }

    #[tokio::test(start_paused = true)]
    async fn partial_read_timeout_returns_received_bytes_without_waiting_for_real_time() {
        let read = tokio::spawn(async {
            read_complete_sslv2_record(
                &mut ScriptedReader::pending_after(VecDeque::from([Ok(vec![0x80])])),
                &mut [0; 8],
            )
            .await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(3)).await;

        assert_eq!(read.await.unwrap().unwrap(), 1);
    }

    #[tokio::test]
    async fn read_errors_are_classified_by_whether_data_was_received() {
        let mut eof = ScriptedReader::new(VecDeque::new());
        assert_eq!(
            read_complete_sslv2_record(&mut eof, &mut [0; 8])
                .await
                .unwrap(),
            0
        );

        for kind in [ErrorKind::TimedOut, ErrorKind::WouldBlock] {
            let mut empty_timeout =
                ScriptedReader::new(VecDeque::from([Err(io::Error::from(kind))]));
            assert_eq!(
                read_complete_sslv2_record(&mut empty_timeout, &mut [0; 8])
                    .await
                    .unwrap_err()
                    .kind(),
                ErrorKind::TimedOut,
                "an empty {kind:?} read should be treated as a timeout"
            );
        }

        let mut partial_eof = ScriptedReader::new(VecDeque::from([
            Ok(vec![0x80]),
            Err(io::Error::from(ErrorKind::UnexpectedEof)),
        ]));
        assert_eq!(
            read_complete_sslv2_record(&mut partial_eof, &mut [0; 8])
                .await
                .unwrap(),
            1
        );

        let mut unexpected_error = ScriptedReader::new(VecDeque::from([Err(io::Error::from(
            ErrorKind::PermissionDenied,
        ))]));
        assert_eq!(
            read_complete_sslv2_record(&mut unexpected_error, &mut [0; 8])
                .await
                .expect_err("unexpected read errors should propagate")
                .kind(),
            ErrorKind::PermissionDenied
        );
    }

    #[tokio::test]
    async fn partial_record_stops_on_recoverable_read_errors() {
        for kind in [
            ErrorKind::TimedOut,
            ErrorKind::WouldBlock,
            ErrorKind::UnexpectedEof,
            ErrorKind::ConnectionReset,
        ] {
            let mut reader =
                ScriptedReader::new(VecDeque::from([Ok(vec![0x80]), Err(io::Error::from(kind))]));

            assert_eq!(
                read_complete_sslv2_record(&mut reader, &mut [0; 8])
                    .await
                    .unwrap(),
                1,
                "partial record should be returned for {kind:?}"
            );
        }
    }
}
