use cipherrun::protocols::alpn::AlpnTester;
use cipherrun::utils::network::Target;
use std::sync::Arc;

async fn start_tls_server(
    alpn_protocols: Vec<Vec<u8>>,
    connections: usize,
) -> (Target, tokio::task::JoinHandle<()>) {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("test certificate should be generated");
    let key = rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
        certificate.signing_key.serialize_der(),
    ));
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        cipherrun::utils::rustls_provider::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("the selected provider supports the default protocol versions")
    .with_no_client_auth()
    .with_single_cert(vec![certificate.cert.der().clone()], key)
    .expect("test TLS server configuration should be valid");
    config.alpn_protocols = alpn_protocols;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("TLS listener should bind");
    let address = listener
        .local_addr()
        .expect("TLS listener should expose its address");
    let server = tokio::spawn(async move {
        for _ in 0..connections {
            let (stream, _) = listener
                .accept()
                .await
                .expect("TLS connection should be accepted");
            acceptor
                .accept(stream)
                .await
                .expect("TLS handshake should succeed");
        }
    });
    let target = Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()])
        .expect("loopback target should be valid");
    (target, server)
}

#[tokio::test]
async fn public_spdy_probe_reports_no_support_after_complete_local_tls_handshakes() {
    let (target, server) = start_tls_server(Vec::new(), 3).await;
    assert!(
        !AlpnTester::new(target)
            .test_spdy()
            .await
            .expect("three completed TLS probes should establish no SPDY support")
    );
    server.await.expect("TLS server should finish");
}

#[tokio::test]
async fn public_spdy_probe_reports_support_after_negotiating_a_local_protocol() {
    let (target, server) = start_tls_server(vec![b"spdy/3.1".to_vec()], 1).await;
    assert!(
        AlpnTester::new(target)
            .test_spdy()
            .await
            .expect("a negotiated SPDY protocol should be conclusive")
    );
    server.await.expect("TLS server should finish");
}
