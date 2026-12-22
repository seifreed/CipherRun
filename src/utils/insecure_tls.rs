//! TLS client configuration that performs no server-certificate verification.
//!
//! A TLS/SSL scanner must retrieve and inspect certificates from servers whose
//! certificates are expired, self-signed, untrusted, or hostname-mismatched —
//! precisely the cases a verifying client rejects with a fatal handshake error.
//! Retrieving the chain must therefore be decoupled from trusting it; the
//! certificate validator (`certificates::validator`) performs the actual
//! security assessment on the retrieved chain afterwards.

use rustls::ClientConfig;
use std::sync::Arc;

/// Build a `ClientConfig` that accepts any server certificate without
/// verification, so the scanner can fetch chains from misconfigured servers.
///
/// This must only be used for inspection paths. It deliberately bypasses trust
/// validation — the retrieved certificate is analysed, never trusted for a
/// secure channel.
/// Ensure the rustls `ring` crypto provider is installed as the process default.
///
/// rustls 0.23 does not auto-select a crypto provider: building a `ClientConfig`
/// with the default `ClientConfig::builder()` panics with
/// "Could not automatically determine the process-level CryptoProvider" if no
/// provider has been installed. The binary installs it in `main`, but library
/// consumers (and integration tests that bypass `main`) hit the panic. Call
/// this from every config builder so the library is self-contained.
/// `install_default()` is idempotent — a no-op once a provider is installed.
pub(crate) fn ensure_ring_provider() {
    let _ = super::rustls_provider::install_default();
}

pub fn insecure_client_config() -> ClientConfig {
    ensure_ring_provider();
    ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
        .with_no_client_auth()
}

/// Like [`insecure_client_config`] but restricted to `versions` and using
/// `provider` (e.g. a provider reordered to a simulated client's cipher/group preferences).
/// It offers only the provider's signature schemes (no ML-DSA), as the
/// simulated real-world clients do.
pub fn insecure_client_config_with_provider(
    provider: rustls::crypto::CryptoProvider,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> std::result::Result<ClientConfig, rustls::Error> {
    Ok(ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ClassicNoCertVerifier))
        .with_no_client_auth())
}

/// The process-default crypto provider (installing the bundled one first).
pub(crate) fn default_crypto_provider() -> rustls::crypto::CryptoProvider {
    ensure_ring_provider();
    rustls::crypto::CryptoProvider::get_default()
        .map(|provider| provider.as_ref().clone())
        .expect("ensure_ring_provider installs a process-default crypto provider")
}

/// Like [`insecure_client_config`] but presenting a client certificate for
/// mutual TLS.
///
/// mTLS servers are predominantly internal/corporate endpoints fronted by
/// private or self-signed CAs — exactly the certificates a verifying client
/// rejects. The scanner must still probe protocols and retrieve the chain from
/// such hosts (trust is assessed separately by the certificate validator), so
/// server-certificate verification is deliberately bypassed here just as in the
/// non-mTLS inspection path.
pub fn insecure_client_config_with_client_auth(
    cert_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> std::result::Result<ClientConfig, rustls::Error> {
    ensure_ring_provider();
    ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
        .with_client_auth_cert(cert_chain, key)
}

/// ML-DSA signature schemes (draft-ietf-tls-mldsa; IANA 0x0904-0x0906).
///
/// rustls' `ring` provider (the full build's default) cannot verify ML-DSA,
/// so its scheme list omits them. A server holding only an ML-DSA
/// certificate aborts a TLS 1.3 handshake whose signature_algorithms lacks
/// them, so inspection probes must offer them explicitly.
pub(crate) const ML_DSA_SCHEMES: [rustls::SignatureScheme; 3] = [
    rustls::SignatureScheme::ML_DSA_44,
    rustls::SignatureScheme::ML_DSA_65,
    rustls::SignatureScheme::ML_DSA_87,
];

/// Signature schemes the bundled crypto provider can verify.
fn provider_verify_schemes() -> Vec<rustls::SignatureScheme> {
    #[cfg(feature = "rustls")]
    {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }

    #[cfg(not(feature = "rustls"))]
    {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The provider's schemes followed by any ML-DSA scheme it lacks.
fn inspection_verify_schemes() -> Vec<rustls::SignatureScheme> {
    let mut schemes = provider_verify_schemes();
    let missing: Vec<_> = ML_DSA_SCHEMES
        .into_iter()
        .filter(|scheme| !schemes.contains(scheme))
        .collect();
    schemes.extend(missing);
    schemes
}

/// Server-certificate verifier that accepts every certificate.
///
/// It offers every scheme the provider knows plus ML-DSA: nothing is
/// verified, so the probe can reach servers that authenticate with
/// post-quantum certificates too.
#[derive(Debug)]
pub(crate) struct NoCertVerifier;

/// Like [`NoCertVerifier`] but offering only the provider's schemes, for
/// simulations of real clients that do not offer ML-DSA.
#[derive(Debug)]
pub(crate) struct ClassicNoCertVerifier;

impl rustls::client::danger::ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        inspection_verify_schemes()
    }
}

impl rustls::client::danger::ServerCertVerifier for ClassicNoCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        NoCertVerifier.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        NoCertVerifier.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        NoCertVerifier.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        provider_verify_schemes()
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use std::time::{Duration, SystemTime};

    #[test]
    fn accepts_arbitrary_certificate() {
        let verifier = NoCertVerifier;
        let cert = CertificateDer::from(vec![0x30, 0x00]);
        let server_name = ServerName::try_from("example.com").expect("valid name");
        let now = UnixTime::since_unix_epoch(Duration::from_secs(
            SystemTime::UNIX_EPOCH
                .elapsed()
                .map(|d| d.as_secs())
                .unwrap_or(0),
        ));

        assert!(
            verifier
                .verify_server_cert(&cert, &[], &server_name, &[], now)
                .is_ok()
        );
    }

    #[test]
    fn builds_client_config() {
        // The process-level crypto provider is installed by the binary at
        // startup; install it here so the config builder has one in tests.
        let _ = crate::utils::rustls_provider::install_default();
        let _config = insecure_client_config();
    }

    #[test]
    fn verifier_advertises_tls13_signature_schemes() {
        let schemes = NoCertVerifier.supported_verify_schemes();

        assert!(schemes.contains(&rustls::SignatureScheme::RSA_PSS_SHA256));
        assert!(schemes.contains(&rustls::SignatureScheme::ED25519));
    }

    #[test]
    fn inspection_verifier_offers_ml_dsa_once_and_classic_verifier_does_not() {
        let inspection = NoCertVerifier.supported_verify_schemes();
        for scheme in ML_DSA_SCHEMES {
            assert_eq!(inspection.iter().filter(|s| **s == scheme).count(), 1);
        }
        assert_eq!(inspection[0], provider_verify_schemes()[0]);

        let classic = ClassicNoCertVerifier.supported_verify_schemes();
        assert_eq!(classic, provider_verify_schemes());
    }

    #[test]
    fn classic_verifier_accepts_everything() {
        let verifier = ClassicNoCertVerifier;
        let cert = CertificateDer::from(vec![0x30, 0x00]);
        let server_name = ServerName::try_from("example.com").expect("valid name");
        let now = UnixTime::since_unix_epoch(Duration::from_secs(1));
        assert!(
            verifier
                .verify_server_cert(&cert, &[], &server_name, &[], now)
                .is_ok()
        );
        use rustls::internal::msgs::codec::{Codec, Reader};
        let mut data = rustls::SignatureScheme::ED25519.get_encoding();
        data.extend_from_slice(&0u16.to_be_bytes());
        let dss = rustls::DigitallySignedStruct::read(&mut Reader::init(&data))
            .expect("signature should decode");
        assert!(verifier.verify_tls12_signature(b"m", &cert, &dss).is_ok());
        assert!(verifier.verify_tls13_signature(b"m", &cert, &dss).is_ok());
    }
}
