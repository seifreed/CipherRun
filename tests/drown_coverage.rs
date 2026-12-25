use cipherrun::utils::network::Target;
use cipherrun::vulnerabilities::drown::{DrownTestResult, DrownTester};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// An SSLv2 SERVER-HELLO (RFC draft-hickman-netscape-ssl-00) with a dummy
/// certificate, a 16-byte connection ID and the given cipher specs.
fn sslv2_server_hello(cipher_specs: &[[u8; 3]]) -> Vec<u8> {
    let certificate = [0x30; 32];
    let connection_id = [0x5a; 16];
    let cipher_specs_len = u16::try_from(cipher_specs.len() * 3).expect("cipher specs length");
    let mut body = vec![0x04, 0x00, 0x01, 0x00, 0x02];
    body.extend_from_slice(&(certificate.len() as u16).to_be_bytes());
    body.extend_from_slice(&cipher_specs_len.to_be_bytes());
    body.extend_from_slice(&(connection_id.len() as u16).to_be_bytes());
    body.extend_from_slice(&certificate);
    for spec in cipher_specs {
        body.extend_from_slice(spec);
    }
    body.extend_from_slice(&connection_id);
    let body_len = u16::try_from(body.len())
        .expect("record length")
        .to_be_bytes();
    let mut record = vec![0x80 | body_len[0], body_len[1]];
    record.extend_from_slice(&body);
    record
}

/// Answers both DROWN probes (SSLv2 support, then export ciphers) with the
/// same SERVER-HELLO listing `cipher_specs`.
async fn drown_against_server_hello(cipher_specs: &'static [[u8; 3]]) -> DrownTestResult {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test listener should bind");
    let port = listener.local_addr().expect("listener address").port();
    let server = tokio::spawn(async move {
        let response = sslv2_server_hello(cipher_specs);
        for _ in 0..2 {
            let (mut socket, _) = listener.accept().await.expect("probe should connect");
            // The whole CLIENT-HELLO: closing with part of it unread would
            // reset the connection, and Winsock discards the answer a reset
            // follows.
            let mut header = [0; 2];
            socket
                .read_exact(&mut header)
                .await
                .expect("client hello should arrive");
            let mut body = vec![0; usize::from(u16::from_be_bytes([header[0] & 0x7f, header[1]]))];
            socket
                .read_exact(&mut body)
                .await
                .expect("whole client hello should arrive");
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
    result
}

#[tokio::test]
async fn public_drown_probe_reads_records_from_a_loopback_peer() {
    // SSL_CK_RC4_128_EXPORT40_WITH_MD5, one of the offered export suites.
    let result = drown_against_server_hello(&[[0x02, 0x00, 0x80]]).await;

    assert!(result.vulnerable);
    assert!(result.sslv2_supported);
    assert!(result.sslv2_export_ciphers);
}

#[tokio::test]
async fn public_drown_probe_does_not_claim_export_ciphers_for_an_empty_list() {
    // OpenSSL before 1.0.2f with SSLv2 ciphers disabled lists no cipher, yet
    // stays exploitable (CVE-2015-3197).
    let result = drown_against_server_hello(&[]).await;

    assert!(result.vulnerable);
    assert!(result.sslv2_supported);
    assert!(!result.sslv2_export_ciphers);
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
