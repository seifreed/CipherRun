use std::time::Duration;

use crate::constants::{CONTENT_TYPE_HANDSHAKE, TLS_RECORD_HEADER_SIZE};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::timeout;

pub(super) async fn complete_tls_record(
    stream: &mut TcpStream,
    max_len: usize,
    read_timeout: Duration,
) -> std::io::Result<Vec<u8>> {
    let mut response = vec![0u8; max_len];
    let mut total = 0usize;
    loop {
        if total >= response.len() {
            break;
        }
        let read_buf = &mut response[total..];
        let n = match timeout(read_timeout, stream.read(read_buf)).await {
            Ok(read) => read?,
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "heartbeat response read timed out",
                ));
            }
        };
        if n == 0 {
            break;
        }
        total += n;
        // A warning alert (unrecognized_name for the SNI) may precede the
        // ServerHello without ending the handshake.
        while let Some(skip) =
            crate::protocols::tls_record::leading_warning_alert_len(&response[..total])
        {
            response.copy_within(skip..total, 0);
            total -= skip;
        }
        if total >= TLS_RECORD_HEADER_SIZE {
            let record_len = u16::from_be_bytes([response[3], response[4]]) as usize;
            let record_total = TLS_RECORD_HEADER_SIZE + record_len;
            if record_total > response.len() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "heartbeat response record length exceeds buffer",
                ));
            }
            if total >= record_total {
                break;
            }
        }
    }
    response.truncate(total);
    Ok(response)
}

/// Most handshake records the server sends before the heartbeat answer:
/// Certificate, CertificateStatus, ServerKeyExchange, CertificateRequest and
/// ServerHelloDone fit comfortably under this bound.
const MAX_SKIPPED_HANDSHAKE_RECORDS: usize = 32;

/// Reads whole records and returns the first one that is not a handshake
/// record. The rest of the server's first flight (Certificate ...
/// ServerHelloDone) can still be arriving when the heartbeat is answered, and
/// it must not be mistaken for the answer.
pub(super) async fn next_non_handshake_record(
    stream: &mut TcpStream,
    read_timeout: Duration,
) -> std::io::Result<Vec<u8>> {
    for _ in 0..MAX_SKIPPED_HANDSHAKE_RECORDS {
        let mut record = vec![0u8; TLS_RECORD_HEADER_SIZE];
        read_exact_within(stream, &mut record, read_timeout).await?;
        let record_len = u16::from_be_bytes([record[3], record[4]]) as usize;
        record.resize(TLS_RECORD_HEADER_SIZE + record_len, 0);
        read_exact_within(stream, &mut record[TLS_RECORD_HEADER_SIZE..], read_timeout).await?;
        if record[0] != CONTENT_TYPE_HANDSHAKE {
            return Ok(record);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "no heartbeat answer after the server's handshake records",
    ))
}

async fn read_exact_within(
    stream: &mut TcpStream,
    buf: &mut [u8],
    read_timeout: Duration,
) -> std::io::Result<()> {
    match timeout(read_timeout, stream.read_exact(buf)).await {
        Ok(read) => read.map(|_| ()),
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "heartbeat response read timed out",
        )),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{io::AsyncWriteExt, net::TcpListener};

    async fn connected_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let address = listener
            .local_addr()
            .expect("listener should have an address");
        let (client, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
        (
            client.expect("loopback connection should succeed"),
            accepted.expect("loopback listener should accept").0,
        )
    }

    #[tokio::test]
    async fn reads_a_complete_tls_record() {
        let (mut client, mut peer) = connected_pair().await;
        let expected = [22, 3, 3, 0, 3, 1, 2, 3];
        peer.write_all(&expected).await.unwrap();

        assert_eq!(
            complete_tls_record(&mut client, 16, Duration::from_secs(1))
                .await
                .unwrap(),
            expected
        );
    }

    #[tokio::test]
    async fn skips_a_warning_alert_before_the_server_hello() {
        // Regression: a warning unrecognized_name alert ahead of the
        // ServerHello (`openssl s_server -servername other`) was returned as
        // the server's answer, and Heartbleed reported that no TLS protocol
        // connection succeeded.
        let (mut client, mut peer) = connected_pair().await;
        let server_hello = [22, 3, 3, 0, 3, 2, 0, 0];
        peer.write_all(&[21, 3, 3, 0, 2, 1, 112]).await.unwrap();
        peer.write_all(&server_hello).await.unwrap();

        assert_eq!(
            complete_tls_record(&mut client, 16, Duration::from_secs(1))
                .await
                .unwrap(),
            server_hello
        );
    }

    #[tokio::test]
    async fn returns_partial_data_when_peer_closes_before_a_full_header() {
        let (mut client, mut peer) = connected_pair().await;
        peer.write_all(&[22, 3]).await.unwrap();
        drop(peer);

        assert_eq!(
            complete_tls_record(&mut client, 16, Duration::from_secs(1))
                .await
                .unwrap(),
            [22, 3]
        );
    }

    #[tokio::test]
    async fn reports_read_timeout() {
        let (mut client, _peer) = connected_pair().await;

        let error = complete_tls_record(&mut client, 16, Duration::from_millis(1))
            .await
            .expect_err("idle peer should time out");

        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn rejects_record_larger_than_buffer() {
        let (mut client, mut peer) = connected_pair().await;
        peer.write_all(&[22, 3, 3, 0, 20]).await.unwrap();

        let error = complete_tls_record(&mut client, 10, Duration::from_secs(1))
            .await
            .expect_err("record must fit the buffer");

        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn zero_length_buffer_returns_without_reading() {
        let (mut client, _peer) = connected_pair().await;

        assert!(
            complete_tls_record(&mut client, 0, Duration::from_secs(1))
                .await
                .unwrap()
                .is_empty()
        );
    }
}
