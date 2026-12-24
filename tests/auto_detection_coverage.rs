use cipherrun::protocols::auto_detection::{ApplicationProtocol, ProtocolDetector};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::time::{Duration, sleep};

#[tokio::test]
async fn empty_banner_without_http_port_returns_unknown() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.shutdown().await.unwrap();
    });

    let detected = ProtocolDetector::detect("127.0.0.1", port)
        .await
        .expect("an empty banner should return an unknown protocol");
    server.await.unwrap();

    assert_eq!(detected.protocol, ApplicationProtocol::Unknown);
    assert_eq!(detected.version, None);
    assert_eq!(detected.banner, None);
    assert_eq!(detected.confidence, 0.0);
}

#[tokio::test]
async fn partial_unknown_banner_is_returned_after_peer_eof() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.write_all(b"custom binary service").await.unwrap();
        stream.shutdown().await.unwrap();
    });

    let detected = ProtocolDetector::detect("127.0.0.1", port)
        .await
        .expect("a partial unknown banner should be returned");
    server.await.unwrap();

    assert_eq!(detected.protocol, ApplicationProtocol::Unknown);
    assert_eq!(detected.banner.as_deref(), Some("custom binary service"));
}

#[tokio::test]
async fn production_banner_read_timeout_is_reported() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.unwrap();
        accepted_tx.send(()).unwrap();
        sleep(Duration::from_millis(3_200)).await;
    });

    let error = ProtocolDetector::detect("127.0.0.1", port)
        .await
        .expect_err("a stalled production banner should time out");
    accepted_rx.await.unwrap();
    server.await.unwrap();

    assert!(matches!(error, cipherrun::TlsError::Timeout { .. }));
}

#[tokio::test]
async fn refused_connection_error_is_propagated() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let error = ProtocolDetector::detect("127.0.0.1", port)
        .await
        .expect_err("a refused connection should be returned to the caller");

    assert!(matches!(error, cipherrun::TlsError::IoError { .. }));
}

#[tokio::test]
async fn reset_during_banner_read_is_propagated() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        socket2::SockRef::from(&stream)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(stream);
    });

    let error = ProtocolDetector::detect("127.0.0.1", port)
        .await
        .expect_err("a reset while reading a banner should be returned to the caller");
    server.await.unwrap();

    assert!(matches!(error, cipherrun::TlsError::IoError { .. }));
}
