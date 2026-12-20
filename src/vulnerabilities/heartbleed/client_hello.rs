use crate::Result;
use crate::protocols::handshake::ClientHelloBuilder;
use crate::protocols::{Extension, Protocol};

pub(super) fn with_heartbeat_extension(
    protocol: Protocol,
    target_hostname: &str,
    sni_hostname: Option<&str>,
) -> Result<Vec<u8>> {
    let mut builder = ClientHelloBuilder::new(protocol);
    // Heartbleed is independent of the negotiated suite; a CBC-only offer made
    // GCM-only servers answer handshake_failure, leaving the check untestable.
    builder.for_broad_compatibility();
    builder.add_extension(Extension::new(0x000f, vec![0x01]));

    let sni = crate::utils::network::sni_hostname_for_target(target_hostname, sni_hostname);
    builder.build_with_defaults(sni.as_deref())
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::vulnerabilities::test_support::offered_cipher_suites;

    #[test]
    fn tls12_probe_offers_aead_suites_for_cbc_disabled_servers() {
        let hello = with_heartbeat_extension(Protocol::TLS12, "example.com", None).unwrap();
        let ciphers = offered_cipher_suites(&hello);

        // ECDHE-ECDSA/RSA AES-GCM: without them, GCM-only servers answer the
        // probe with handshake_failure and Heartbleed is reported untestable.
        for suite in [0xc02b, 0xc02f, 0xc02c, 0xc030] {
            assert!(ciphers.contains(&suite), "missing {suite:#06x}");
        }
        // CBC suites remain for TLS 1.0/1.1 servers.
        assert!(ciphers.contains(&0xc014));
    }
}
