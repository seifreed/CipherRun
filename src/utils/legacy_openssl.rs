//! OpenSSL client policy for scanner probes that must reach legacy servers.
//!
//! OpenSSL's default client policy (security level 1 and rust-openssl's
//! `SslConnector` cipher list) refuses TLS 1.0/1.1, SHA-1 handshake
//! signatures, DH groups and keys under 80 bits of security, and anonymous,
//! IDEA, SEED and DSS suites. A probe that only needs *a* handshake (to send
//! an HTTP request, read SCTs, resume a session) would then fail locally on a
//! server offering nothing else, and report the check as inconclusive or
//! wrong. These probes test the server, not whether a modern client connects.

use openssl::error::ErrorStack;
use openssl::ssl::SslContextBuilder;

/// Every TLS 1.2-and-older suite OpenSSL can offer, legacy ones included.
/// `ALL` leaves out the NULL-encryption suites (`eNULL`); `COMPLEMENTOFALL`
/// adds them back, so a server offering only NULL suites still completes
/// the handshake (as the certificate phase's fallback list already does).
pub(crate) const LEGACY_INTEROP_CIPHERS: &str = "ALL:COMPLEMENTOFALL:@SECLEVEL=0";

/// Offer every suite and protocol version at security level 0, so the
/// handshake succeeds with any server the local OpenSSL can talk to.
pub(crate) fn accept_legacy_servers(builder: &mut SslContextBuilder) -> Result<(), ErrorStack> {
    builder.set_security_level(0);
    builder.set_cipher_list(LEGACY_INTEROP_CIPHERS)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};

    #[test]
    fn legacy_only_server_completes_the_handshake() {
        for (version, suite) in [
            (SslVersion::TLS1, "AECDH-AES128-SHA"),
            (SslVersion::TLS1_2, "ECDHE-ECDSA-NULL-SHA"),
        ] {
            assert_eq!(handshake_version(version, suite), Some(version), "{suite}");
        }
    }

    fn handshake_version(version: SslVersion, suite: &str) -> Option<SslVersion> {
        let acceptor = crate::vulnerabilities::test_support::legacy_cipher_acceptor(version, suite);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            acceptor.accept(socket).is_ok()
        });
        let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
        builder.set_verify(SslVerifyMode::NONE);
        accept_legacy_servers(&mut builder).unwrap();
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let tls = builder.build().connect("localhost", stream).unwrap();
        assert!(server.join().unwrap());
        tls.ssl().version2()
    }
}
