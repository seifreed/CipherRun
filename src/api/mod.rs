// API Module - REST API Server for CipherRun

pub mod adapters;
pub mod config;
pub mod contract;
pub mod jobs;
pub mod middleware;
pub mod models;
pub mod openapi;
pub mod presenters;
pub mod routes;
pub mod server;
pub mod state;
#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(crate) mod test_support;
pub mod ws;

// Re-export commonly used types
pub use config::{ApiConfig, ApiCredential, ApiCredentialStore, Permission};
pub use server::ApiServer;
pub use state::AppState;

/// API module version
pub const API_VERSION: &str = "1.0.0";

/// API module tests
#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_api_version() {
        #[allow(clippy::absurd_extreme_comparisons)]
        {
            assert!(!API_VERSION.is_empty());
        }
    }

    #[test]
    fn test_default_config() {
        let config = ApiConfig::default();
        assert_eq!(config.port, 8080);
        // CORS disabled by default for security (changed from true to false)
        assert!(!config.enable_cors);
    }
}
