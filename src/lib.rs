#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]
// CipherRun - A fast, modular, and scalable TLS/SSL security scanner
// Copyright (C) 2024 CipherRun Team
// Licensed under GPL-3.0-or-later
#![recursion_limit = "512"]

//! CipherRun is a comprehensive TLS/SSL security scanner written in Rust.
//! It provides extensive testing capabilities for TLS/SSL protocols, ciphers,
//! vulnerabilities, and certificate validation.

#[cfg(feature = "api")]
pub mod api;
pub mod application;
pub mod certificates;
pub mod ciphers;
pub mod cli;
pub mod client_sim;
pub mod commands;
pub mod compliance;
pub mod constants;
#[cfg(feature = "ct")]
pub mod ct_logs;
pub mod data;
pub mod db;
pub mod error;
pub mod external;
pub mod fingerprint;
pub mod http;
pub mod input;
pub mod logging;
pub mod mail_security;
#[cfg(feature = "monitoring")]
pub mod monitor;
pub mod output;
pub mod policy;
pub mod pqc;
pub mod protocols;
pub mod rating;
pub mod scanner;
pub mod security;
pub mod starttls;
#[cfg(feature = "otel")]
pub mod telemetry;
#[cfg(test)]
pub(crate) mod test_tracing;
pub mod utils;
pub mod vulnerabilities;

// Kani formal verification proof harnesses
// Only compiled when running Kani verification
#[cfg(kani)]
pub mod proofs;

// Re-export commonly used types
pub use crate::application::ScanRequest;
pub use crate::cli::Args;
pub use crate::error::{CertificateValidationError, TlsError};
pub use crate::output::OutputFormat;
pub use crate::scanner::Scanner;

/// Result type for CipherRun operations
///
/// This is the standard Result type used throughout CipherRun, wrapping
/// the structured TlsError enum for better error handling and exhaustive matching.
///
/// # Examples
///
/// ```no_run
/// use cipherrun::{Result, TlsError};
///
/// fn connect_to_server(addr: &str) -> Result<()> {
///     // Function implementation
///     Ok(())
/// }
/// ```
pub type Result<T> = std::result::Result<T, TlsError>;

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_result_alias_ok() {
        fn do_ok() -> Result<()> {
            Ok(())
        }

        assert!(do_ok().is_ok());
    }
}
