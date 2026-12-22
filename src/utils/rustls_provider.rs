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
pub(crate) fn default_provider() -> rustls::crypto::CryptoProvider {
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
