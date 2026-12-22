use crate::Result;
use crate::protocols::Protocol;
use crate::protocols::handshake::ClientHelloBuilder;

/// TLS 1.2 ClientHello offering the broad probe suites with the usual
/// extensions, so TLS 1.0-1.2, ECDHE-only and AEAD-only servers all answer
/// with a ServerHello; carries `sni` so SNI-routed servers answer for the
/// scanned name.
pub(super) fn broad_tls12(sni: Option<&str>) -> Result<Vec<u8>> {
    let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
    builder.for_broad_compatibility();
    builder.build_with_defaults(sni)
}
