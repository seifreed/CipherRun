use crate::Result;
use crate::protocols::Protocol;
use crate::protocols::handshake::ClientHelloBuilder;

// The compression verdict does not depend on the negotiated suite. Offering
// only static-RSA suites with no extensions made ECDHE-only and ECDSA-only
// servers answer handshake_failure, which left CRIME inconclusive; offer a
// broad suite list plus supported_groups/signature_algorithms/SNI instead.
pub(super) fn with_compression(sni: Option<&str>) -> Result<Vec<u8>> {
    let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
    builder.for_broad_compatibility().with_compression(true);
    builder.build_with_defaults(sni)
}

pub(super) fn with_npn(sni: Option<&str>) -> Result<Vec<u8>> {
    let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
    builder
        .for_broad_compatibility()
        .with_compression(true)
        .add_npn();
    builder.build_with_defaults(sni)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::vulnerabilities::test_support::{offered_cipher_suites, offered_extension_types};

    #[test]
    fn compression_probes_reach_ecdhe_and_ecdsa_only_servers() {
        for hello in [
            with_compression(Some("example.com")).unwrap(),
            with_npn(Some("example.com")).unwrap(),
        ] {
            let ciphers = offered_cipher_suites(&hello);
            for suite in [0xc02b, 0xc02f, 0x009c] {
                assert!(ciphers.contains(&suite), "missing {suite:#06x}");
            }
            let extensions = offered_extension_types(&hello);
            // SNI, supported_groups and signature_algorithms are required by
            // ECDHE/ECDSA servers to complete the ServerHello.
            for extension in [0x0000, 0x000a, 0x000d] {
                assert!(extensions.contains(&extension), "missing {extension:#06x}");
            }
        }
        assert!(!offered_extension_types(&with_compression(None).unwrap()).contains(&0x0000));
    }
}
