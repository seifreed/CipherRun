// Certificate Transparency Logs Streaming Module
//
// This module provides real-time streaming of Certificate Transparency logs
// for subdomain discovery and certificate intelligence gathering.

pub mod client;
pub mod parser;
pub mod sources;
pub mod stats;
pub mod streamer;

pub use client::CtClient;
pub use parser::{CertType, CtLogEntry, Parser};
pub use sources::{LogSource, SourceManager};
pub use stats::Stats;
pub use streamer::{CtConfig, CtStreamer};

use crate::error::TlsError;

/// Consumer for CT entries discovered by the streaming engine.
#[async_trait::async_trait]
pub trait CtEntrySink: Send + Sync {
    async fn handle_entry(&self, entry: &CtLogEntry) -> Result<()>;
}

/// Result type for CT logs operations
pub type Result<T> = std::result::Result<T, TlsError>;

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ct_logs_result_alias() {
        fn ok_result() -> Result<()> {
            Ok(())
        }

        assert!(ok_result().is_ok());
    }

    #[test]
    fn test_ct_logs_result_alias_err() {
        fn err_result() -> Result<()> {
            Err(crate::error::TlsError::Other("fail".to_string()))
        }

        assert!(err_result().is_err());
    }

    #[test]
    fn test_reexports_constructible() {
        let _client = CtClient::new();
        let _config = CtConfig::default();
        let _stats = Stats::default();
    }
}
