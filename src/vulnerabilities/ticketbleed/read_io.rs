use std::time::Duration;

use crate::constants::TLS_RECORD_HEADER_SIZE;
use tokio::io::AsyncReadExt;
use tokio::time::timeout;

pub(super) async fn complete_tls_record(
    stream: &mut tokio::net::TcpStream,
    buffer: &mut [u8],
    per_read_timeout: Duration,
) -> std::io::Result<usize> {
    let mut total = 0usize;
    loop {
        if total >= buffer.len() {
            break;
        }
        let n = match timeout(per_read_timeout, stream.read(&mut buffer[total..])).await {
            Ok(Ok(n)) => n,
            _ => break,
        };
        if n == 0 {
            break;
        }
        total += n;
        // A warning alert (unrecognized_name for the SNI) may precede the
        // ServerHello without ending the handshake.
        while let Some(skip) =
            crate::protocols::tls_record::leading_warning_alert_len(&buffer[..total])
        {
            buffer.copy_within(skip..total, 0);
            total -= skip;
        }
        if total >= TLS_RECORD_HEADER_SIZE {
            let record_len = u16::from_be_bytes([buffer[3], buffer[4]]) as usize;
            let record_total = TLS_RECORD_HEADER_SIZE + record_len;
            if record_total > buffer.len() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Ticketbleed TLS record length exceeds buffer",
                ));
            }
            if total >= record_total {
                break;
            }
        }
    }
    Ok(total)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn skips_a_warning_alert_before_the_server_hello() {
        // Regression: a warning unrecognized_name alert ahead of the
        // ServerHello (Apache without a matching ServerName) was returned as
        // the answer to the resumption hello, leaving Ticketbleed
        // inconclusive.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap();
            peer.write_all(&[21, 3, 3, 0, 2, 1, 112]).await.unwrap();
            peer.write_all(&[22, 3, 3, 0, 3, 2, 0, 0]).await.unwrap();
            peer
        });
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _peer = server.await.unwrap();
        let mut buffer = [0u8; 64];

        let read = complete_tls_record(&mut client, &mut buffer, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(&buffer[..read], [22, 3, 3, 0, 3, 2, 0, 0]);
    }
}
