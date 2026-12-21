use crate::Result;
use crate::protocols::Protocol;
use crate::protocols::handshake::ClientHelloBuilder;

/// TLS 1.0 RSA-only ClientHello; carries `sni` so SNI-routed servers answer
/// for the scanned name.
pub(super) fn minimal_tls10_rsa(sni: Option<&str>) -> Result<Vec<u8>> {
    let mut builder = ClientHelloBuilder::new(Protocol::TLS10);
    builder.for_rsa_key_exchange();
    match sni {
        Some(host) => {
            builder.add_sni(host)?;
            builder.build()
        }
        None => builder.build_minimal(),
    }
}
