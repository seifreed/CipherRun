use cipherrun::utils::network::Target;
use cipherrun::vulnerabilities::drown::DrownTester;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn public_drown_probe_reads_records_from_a_loopback_peer() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test listener should bind");
    let port = listener.local_addr().expect("listener address").port();
    let server = tokio::spawn(async move {
        let mut response = vec![0x80, 0x40, 0x04];
        response.resize(66, 0);
        for _ in 0..2 {
            let (mut socket, _) = listener.accept().await.expect("probe should connect");
            let mut client_hello = [0; 128];
            let length = socket
                .read(&mut client_hello)
                .await
                .expect("client hello should arrive");
            assert!(length > 0);
            socket
                .write_all(&response)
                .await
                .expect("SSLv2 response should send");
        }
    });
    let target = Target::with_ips(
        "example.com".to_string(),
        port,
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    )
    .expect("loopback target should be valid");

    let result = DrownTester::new(target)
        .test()
        .await
        .expect("loopback SSLv2 probes should complete");
    server
        .await
        .expect("test server should complete both probes");

    assert!(result.vulnerable);
    assert!(result.sslv2_supported);
    assert!(result.sslv2_export_ciphers);
}

#[tokio::test]
async fn public_drown_probe_classifies_partial_connection_resets() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test listener should bind");
    let port = listener.local_addr().expect("listener address").port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("probe should connect");
        let mut client_hello = [0; 128];
        let length = socket
            .read(&mut client_hello)
            .await
            .expect("client hello should arrive");
        assert!(length > 0);
        socket
            .write_all(&[0x80])
            .await
            .expect("partial SSLv2 response should send");
        tokio::time::sleep(Duration::from_millis(20)).await;
        #[allow(deprecated)]
        socket
            .set_linger(Some(Duration::ZERO))
            .expect("server socket should reset on drop");
    });
    let target = Target::with_ips(
        "example.com".to_string(),
        port,
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    )
    .expect("loopback target should be valid");

    let result = DrownTester::new(target)
        .test()
        .await
        .expect("partial response resets should remain inconclusive");
    server.await.expect("reset server should complete");

    assert!(!result.vulnerable);
    assert!(result.details.contains("inconclusive"));
}
