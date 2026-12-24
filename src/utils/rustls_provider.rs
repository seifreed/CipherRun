//! Process-level rustls provider selection.
//!
//! The full build opts into `ring`; reduced builds keep rustls' default
//! provider so they remain usable without the optional feature.

#[derive(Debug, Clone, Copy)]
pub struct ProviderInstallError;

impl std::fmt::Display for ProviderInstallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a rustls crypto provider is already installed")
    }
}

impl std::error::Error for ProviderInstallError {}

/// The crypto provider selected for this build: `ring` with the `rustls`
/// feature, rustls' default `aws-lc-rs` provider otherwise.
pub fn default_provider() -> rustls::crypto::CryptoProvider {
    #[cfg(feature = "rustls")]
    {
        rustls::crypto::ring::default_provider()
    }

    #[cfg(not(feature = "rustls"))]
    {
        rustls::crypto::aws_lc_rs::default_provider()
    }
}

pub fn install_default() -> Result<(), ProviderInstallError> {
    default_provider()
        .install_default()
        .map_err(|_| ProviderInstallError)
}

/// rustls config builders for test servers and clients with the selected
/// provider named explicitly. `ServerConfig::builder()` and
/// `ClientConfig::builder()` use the process-level provider, which the full
/// build (ring and aws-lc-rs both compiled in) has only once some other code
/// installed it, so a test using them panicked when run alone.
#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(crate) mod test_config {
    use rustls::{
        ClientConfig, ConfigBuilder, ServerConfig, SupportedProtocolVersion, WantsVerifier,
    };
    use std::sync::Arc;

    pub(crate) fn provider() -> Arc<rustls::crypto::CryptoProvider> {
        Arc::new(super::default_provider())
    }

    /// `ServerConfig::builder()` with the selected provider.
    pub(crate) fn server_builder() -> ConfigBuilder<ServerConfig, WantsVerifier> {
        server_builder_with_versions(rustls::DEFAULT_VERSIONS)
    }

    /// `ServerConfig::builder_with_protocol_versions` with the selected provider.
    pub(crate) fn server_builder_with_versions(
        versions: &[&'static SupportedProtocolVersion],
    ) -> ConfigBuilder<ServerConfig, WantsVerifier> {
        ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(versions)
            .expect("the selected provider supports the test protocol versions")
    }

    /// `ClientConfig::builder()` with the selected provider.
    pub(crate) fn client_builder() -> ConfigBuilder<ClientConfig, WantsVerifier> {
        ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("the selected provider supports the default protocol versions")
    }
}

/// Cipher-suite constants of the selected provider (used by tests only).
#[cfg(test)]
pub(crate) mod cipher_suite {
    #[cfg(feature = "rustls")]
    pub(crate) use rustls::crypto::ring::cipher_suite::*;

    #[cfg(not(feature = "rustls"))]
    pub(crate) use rustls::crypto::aws_lc_rs::cipher_suite::*;
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    #[test]
    fn provider_selection_is_available() {
        let result = super::install_default();
        assert!(
            result.is_ok()
                || result
                    .unwrap_err()
                    .to_string()
                    .contains("already installed")
        );
    }
}
