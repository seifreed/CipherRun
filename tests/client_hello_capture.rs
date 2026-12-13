use cipherrun::fingerprint::ClientHelloCapture;

#[test]
fn public_client_hello_api_round_trips_the_server_name_extension() {
    let hostname = b"capture.example.test";
    let mut server_name = vec![0, (hostname.len() + 3) as u8, 0];
    server_name.extend_from_slice(&(hostname.len() as u16).to_be_bytes());
    server_name.extend_from_slice(hostname);

    let original = ClientHelloCapture::synthetic(
        0x0303,
        vec![0x1301],
        vec![(10, vec![0, 2, 0, 23]), (0, server_name)],
    );
    let encoded = original
        .to_bytes()
        .expect("a valid SNI ClientHello should serialize");
    let parsed = ClientHelloCapture::parse(&encoded)
        .expect("the public parser should accept its serialized ClientHello");

    assert_eq!(
        parsed.get_sni().expect("SNI should parse").as_deref(),
        Some("capture.example.test")
    );

    let extension_free = ClientHelloCapture::synthetic(0x0303, vec![0x1301], vec![]);
    let encoded = extension_free
        .to_bytes()
        .expect("an extension-free ClientHello should serialize");
    let parsed = ClientHelloCapture::parse(&encoded)
        .expect("the public parser should accept an extension-free ClientHello");
    assert!(parsed.extensions.is_empty());
}
