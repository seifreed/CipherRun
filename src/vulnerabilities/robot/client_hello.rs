use crate::Result;
use crate::protocols::Protocol;
use crate::protocols::handshake::ClientHelloBuilder;

/// RSA key-exchange suites (AES-CBC, AES-GCM and 3DES). ROBOT only concerns
/// RSA encryption key exchange, so no forward-secret suites are offered.
pub(super) const RSA_KEY_EXCHANGE_CIPHERS: &[u16] =
    &[0x002f, 0x0035, 0x003c, 0x003d, 0x009c, 0x009d, 0x000a];

/// ClientHello offering TLS 1.2 (the server may negotiate down to TLS 1.0)
/// with RSA key exchange only. A TLS 1.0 maximum made TLS 1.2-only RSA servers
/// refuse the probe, leaving ROBOT untestable on them. The default extensions
/// include signature_algorithms: without it a TLS 1.2 server assumes SHA-1
/// and OpenSSL refuses to use a SHA-256-signed certificate chain.
pub(super) fn tls12_rsa(sni: Option<&str>) -> Result<Vec<u8>> {
    let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
    builder.add_ciphers(RSA_KEY_EXCHANGE_CIPHERS);
    builder.build_with_defaults(sni)
}
