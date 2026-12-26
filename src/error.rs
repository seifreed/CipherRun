// Error types for CipherRun
//
// This module provides structured error types using thiserror for better error
// handling and exhaustive matching.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use thiserror::Error;

/// Main error type for CipherRun operations
#[derive(Debug, Error)]
pub enum TlsError {
    /// Connection timeout occurred
    #[error("Connection timeout after {duration:?} to {addr}")]
    ConnectionTimeout {
        duration: Duration,
        addr: SocketAddr,
    },

    /// Connection was refused by the remote host
    #[error("Connection refused by {addr}")]
    ConnectionRefused { addr: SocketAddr },

    /// No resolved address of the scan target accepted a TCP connection;
    /// `timed_out` is set when every attempt timed out (no answer at all);
    /// `handshake_failed` when every address accepted the connection but
    /// broke the handshake (a reply that is not TLS, a failed RDP
    /// negotiation); `reason` can quote the server's reply
    #[error("cannot connect to {target} ({reason})")]
    TargetUnreachable {
        target: String,
        reason: String,
        timed_out: bool,
        handshake_failed: bool,
    },

    /// A network probe reached the target but could not complete; `reason` is
    /// a fixed description that never carries raw server data or secrets
    #[error("{probe} of {target} failed: {reason}")]
    ProbeFailed {
        probe: &'static str,
        target: String,
        reason: String,
    },

    /// DNS resolution failed for the hostname
    #[error("DNS resolution failed for {hostname}: {source}")]
    DnsResolutionFailed {
        hostname: String,
        #[source]
        source: io::Error,
    },

    /// Protocol version not supported by the server
    #[error("Protocol {protocol} not supported by server")]
    ProtocolNotSupported { protocol: String },

    /// TLS handshake failed or is invalid
    #[error("Invalid TLS handshake: {details}")]
    InvalidHandshake { details: String },

    /// Certificate validation error
    #[error("Certificate validation failed: {0}")]
    CertificateError(#[from] CertificateValidationError),

    /// Generic I/O error
    #[error("I/O error: {source}")]
    IoError {
        #[source]
        source: io::Error,
    },

    /// HTTP client error
    #[error("HTTP error (status {status}): {details}")]
    HttpError { status: u16, details: String },

    /// Parsing error for data formats
    #[error("Parse error: {message}")]
    ParseError { message: String },

    /// OpenSSL-specific errors
    #[error("OpenSSL error: {0}")]
    OpenSslError(#[from] openssl::error::ErrorStack),

    /// Reqwest HTTP client errors
    #[error("HTTP request failed: {0}")]
    RequestError(#[from] reqwest::Error),

    /// URL parsing errors
    #[error("Invalid URL: {0}")]
    UrlParseError(#[from] url::ParseError),

    /// STARTTLS protocol errors
    #[error("STARTTLS protocol error ({protocol}): {details}")]
    StarttlsError { protocol: String, details: String },

    /// Cipher suite errors
    #[error("Cipher suite error: {message}")]
    CipherError { message: String },

    /// Invalid configuration or parameters
    #[error("Invalid configuration: {message}")]
    ConfigError { message: String },

    /// Timeout occurred during operation
    #[error("Operation timed out{}", .duration.as_ref().map(|d| format!(" after {d:?}")).unwrap_or_default())]
    Timeout { duration: Option<Duration> },

    /// Database operation errors
    #[error("Database error: {0}")]
    DatabaseError(String),

    /// Server sent unexpected response
    #[error("Unexpected server response: {details}")]
    UnexpectedResponse { details: String },

    /// Server closed connection unexpectedly
    #[error("Connection closed by server: {details}")]
    ConnectionClosed { details: String },

    /// Invalid input from user or configuration
    #[error("Invalid input: {message}")]
    InvalidInput { message: String },

    /// Serialization/deserialization errors
    #[error("Serialization error: {0}")]
    SerializationError(#[from] serde_json::Error),

    /// UTF-8 conversion errors
    #[error("UTF-8 conversion error: {0}")]
    Utf8Error(#[from] std::string::FromUtf8Error),

    /// Integer parsing errors
    #[error("Integer parse error: {0}")]
    ParseIntError(#[from] std::num::ParseIntError),

    /// File system errors
    #[error("File system error: {path}: {source}")]
    FileSystemError {
        path: String,
        #[source]
        source: io::Error,
    },

    /// mTLS configuration errors
    #[error("mTLS configuration error: {message}")]
    MtlsError { message: String },

    /// PEM parsing errors
    #[error("PEM parsing error: {0}")]
    PemError(#[from] pem::PemError),

    /// No socket addresses available for the target (DNS resolved but yielded no usable addresses)
    #[error("No socket addresses available for target")]
    NoSocketAddresses,

    /// A persisted scan job record cannot be decoded; `category` is the
    /// decoder's error class, never the stored payload
    #[error("Stored scan job {id} cannot be read ({category} error)")]
    UnreadableStoredJob { id: String, category: &'static str },

    /// A check that was never started, because `reason` (the target
    /// stopped answering earlier in the scan); not a failure of the check
    #[error("Not run: {reason}")]
    NotRun { reason: String },

    /// Generic error with context
    #[error("{0}")]
    Other(String),
}

impl From<io::Error> for TlsError {
    fn from(err: io::Error) -> Self {
        Self::IoError { source: err }
    }
}

impl TlsError {
    /// A failure to read or inspect a file the user named, carrying its path
    /// so the CLI can say which file was wrong (the OS error alone does not).
    pub fn file(path: &std::path::Path, source: io::Error) -> Self {
        Self::FileSystemError {
            path: path.display().to_string(),
            source,
        }
    }

    /// Returns a stable, non-sensitive code suitable for structured telemetry.
    pub fn observability_code(&self) -> &'static str {
        match self {
            Self::ConnectionTimeout { .. } => "connection_timeout",
            Self::ConnectionRefused { .. } => "connection_refused",
            Self::TargetUnreachable { .. } => "target_unreachable",
            Self::ProbeFailed { .. } => "probe_failed",
            Self::DnsResolutionFailed { .. } => "dns_resolution_failed",
            Self::ProtocolNotSupported { .. } => "protocol_not_supported",
            Self::InvalidHandshake { .. } => "invalid_handshake",
            Self::CertificateError(_) => "certificate_validation",
            Self::IoError { .. } => "io_error",
            Self::HttpError { .. } => "http_error",
            Self::ParseError { .. } => "parse_error",
            Self::OpenSslError(_) => "openssl_error",
            Self::RequestError(_) => "request_error",
            Self::UrlParseError(_) => "url_parse_error",
            Self::StarttlsError { .. } => "starttls_error",
            Self::CipherError { .. } => "cipher_error",
            Self::ConfigError { .. } => "configuration_error",
            Self::Timeout { .. } => "timeout",
            Self::DatabaseError(_) => "database_error",
            Self::UnexpectedResponse { .. } => "unexpected_response",
            Self::ConnectionClosed { .. } => "connection_closed",
            Self::InvalidInput { .. } => "invalid_input",
            Self::SerializationError(_) => "serialization_error",
            Self::Utf8Error(_) => "utf8_error",
            Self::ParseIntError(_) => "integer_parse_error",
            Self::FileSystemError { .. } => "filesystem_error",
            Self::MtlsError { .. } => "mtls_error",
            Self::PemError(_) => "pem_error",
            Self::NoSocketAddresses => "no_socket_addresses",
            Self::UnreadableStoredJob { .. } => "unreadable_stored_job",
            Self::NotRun { .. } => "not_run",
            Self::Other(_) => "other",
        }
    }

    /// Whether the failure comes from the caller's own input or
    /// configuration (`invalid_input`, `configuration_error`): an expected
    /// outcome that the `Error:` line explains, logged at WARN rather than
    /// ERROR, which is kept for failures that need investigation.
    pub fn is_caller_error(&self) -> bool {
        matches!(self, Self::InvalidInput { .. } | Self::ConfigError { .. })
    }
}

/// Certificate validation specific errors
#[derive(Debug, Error)]
pub enum CertificateValidationError {
    /// Certificate has expired
    #[error("Certificate expired on {expiry_date}")]
    Expired { expiry_date: String },

    /// Certificate is not yet valid
    #[error("Certificate not valid until {valid_from}")]
    NotYetValid { valid_from: String },

    /// Hostname does not match certificate
    #[error("Hostname {hostname} does not match certificate (expected: {expected})")]
    HostnameMismatch { hostname: String, expected: String },

    /// Certificate chain is incomplete or broken
    #[error("Invalid certificate chain: {reason}")]
    InvalidChain { reason: String },

    /// Certificate is self-signed
    #[error("Certificate is self-signed")]
    SelfSigned,

    /// Certificate has been revoked
    #[error("Certificate has been revoked")]
    Revoked,

    /// Root CA is not trusted
    #[error("Untrusted root CA: {issuer}")]
    UntrustedRoot { issuer: String },

    /// Invalid signature
    #[error("Invalid certificate signature")]
    InvalidSignature,

    /// Weak key size
    #[error("Weak key size: {bits} bits (minimum: {minimum})")]
    WeakKeySize { bits: usize, minimum: usize },

    /// Invalid certificate format or parsing error
    #[error("Certificate parsing error: {details}")]
    ParseError { details: String },
}

// Additional conversions for missing types
impl From<std::str::Utf8Error> for TlsError {
    fn from(err: std::str::Utf8Error) -> Self {
        TlsError::ParseError {
            message: format!("UTF-8 string error: {}", err),
        }
    }
}

impl From<tokio::time::error::Elapsed> for TlsError {
    fn from(_err: tokio::time::error::Elapsed) -> Self {
        // tokio::time::error::Elapsed does not carry the original timeout duration
        TlsError::Timeout { duration: None }
    }
}

impl<S: std::fmt::Debug> From<openssl::ssl::HandshakeError<S>> for TlsError {
    fn from(err: openssl::ssl::HandshakeError<S>) -> Self {
        TlsError::InvalidHandshake {
            details: format!("SSL handshake error: {}", err),
        }
    }
}

impl From<tokio::task::JoinError> for TlsError {
    fn from(err: tokio::task::JoinError) -> Self {
        TlsError::IoError {
            source: std::io::Error::other(format!("Task join error: {}", err)),
        }
    }
}

/// Macro to reduce boilerplate for simple From implementations that convert
/// to TlsError::Other with a formatted message prefix.
///
/// # Example
/// ```ignore
/// impl_from_error!(csv::Error, "CSV error");
/// // Expands to:
/// // impl From<csv::Error> for TlsError {
/// //     fn from(err: csv::Error) -> Self {
/// //         TlsError::Other(format!("CSV error: {}", err))
/// //     }
/// // }
/// ```
macro_rules! impl_from_error {
    ($error_type:ty, $prefix:literal) => {
        impl From<$error_type> for TlsError {
            fn from(err: $error_type) -> Self {
                TlsError::Other(format!(concat!($prefix, ": {}"), err))
            }
        }
    };
}

// Simple error conversions using the macro
impl_from_error!(csv::Error, "CSV error");
impl_from_error!(handlebars::RenderError, "Template render error");
#[cfg(feature = "email")]
impl_from_error!(lettre::address::AddressError, "Email address error");
#[cfg(feature = "email")]
impl_from_error!(lettre::error::Error, "Email error");
#[cfg(feature = "email")]
impl_from_error!(lettre::transport::smtp::Error, "SMTP error");
impl_from_error!(toml::de::Error, "TOML deserialization error");
impl_from_error!(toml::ser::Error, "TOML serialization error");

// This implementation requires a generic type parameter, so it cannot use the macro
impl<W> From<csv::IntoInnerError<W>> for TlsError {
    fn from(err: csv::IntoInnerError<W>) -> Self {
        TlsError::IoError {
            source: std::io::Error::other(format!("CSV writer error: {}", err)),
        }
    }
}

/// Helper macro for creating context-specific errors
#[macro_export]
macro_rules! tls_bail {
    ($msg:literal $(,)?) => {
        return Err($crate::error::TlsError::Other($msg.to_string()))
    };
    ($fmt:expr, $($arg:tt)*) => {
        return Err($crate::error::TlsError::Other(format!($fmt, $($arg)*)))
    };
}

/// Helper macro for creating certificate errors
#[macro_export]
macro_rules! cert_error {
    ($variant:ident { $($field:ident: $value:expr),* $(,)? }) => {
        $crate::error::TlsError::CertificateError(
            $crate::error::CertificateValidationError::$variant { $($field: $value),* }
        )
    };
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn test_connection_timeout_error() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 443);
        let err = TlsError::ConnectionTimeout {
            duration: Duration::from_secs(5),
            addr,
        };

        let msg = err.to_string();
        assert!(msg.contains("timeout"));
        assert!(msg.contains("127.0.0.1:443"));
    }

    #[test]
    fn test_dns_resolution_failed() {
        let io_err = io::Error::new(io::ErrorKind::NotFound, "host not found");
        let err = TlsError::DnsResolutionFailed {
            hostname: "invalid.example".to_string(),
            source: io_err,
        };

        let msg = err.to_string();
        assert!(msg.contains("DNS resolution failed"));
        assert!(msg.contains("invalid.example"));
    }

    #[test]
    fn test_certificate_expired() {
        let cert_err = CertificateValidationError::Expired {
            expiry_date: "2023-01-01".to_string(),
        };
        let err = TlsError::CertificateError(cert_err);

        let msg = err.to_string();
        assert!(msg.contains("expired"));
        assert!(msg.contains("2023-01-01"));
    }

    #[test]
    fn test_certificate_hostname_mismatch() {
        let cert_err = CertificateValidationError::HostnameMismatch {
            hostname: "example.com".to_string(),
            expected: "*.example.org".to_string(),
        };

        let msg = cert_err.to_string();
        assert!(msg.contains("example.com"));
        assert!(msg.contains("*.example.org"));
    }

    #[test]
    fn test_error_conversion_from_io() {
        use std::error::Error;

        let io_err = io::Error::new(io::ErrorKind::ConnectionRefused, "refused");
        let tls_err: TlsError = io_err.into();

        assert!(matches!(tls_err, TlsError::IoError { .. }));
        assert_eq!(tls_err.source().unwrap().to_string(), "refused");
    }

    #[test]
    fn test_error_chain_preserved() {
        use std::error::Error;

        let io_err = io::Error::new(io::ErrorKind::NotFound, "dns failed");
        let err = TlsError::DnsResolutionFailed {
            hostname: "test.example".to_string(),
            source: io_err,
        };

        // Verify the source chain is preserved
        assert!(err.source().is_some());
    }

    #[test]
    fn test_config_error_display() {
        let err = TlsError::ConfigError {
            message: "bad config".to_string(),
        };
        let msg = err.to_string();
        assert!(msg.contains("Invalid configuration"));
        assert!(msg.contains("bad config"));
    }

    #[test]
    fn caller_errors_are_input_and_configuration_errors_only() {
        assert!(
            TlsError::InvalidInput {
                message: "bad flag".to_string()
            }
            .is_caller_error()
        );
        assert!(
            TlsError::ConfigError {
                message: "bad key".to_string()
            }
            .is_caller_error()
        );
        assert!(!TlsError::DatabaseError("down".to_string()).is_caller_error());
        assert!(!TlsError::Other("broken".to_string()).is_caller_error());
    }

    #[test]
    fn observability_code_is_stable_and_excludes_error_details() {
        let err = TlsError::DatabaseError("password=do-not-log".to_string());

        assert_eq!(err.observability_code(), "database_error");
        assert!(!err.observability_code().contains("do-not-log"));
    }

    #[test]
    fn observability_code_covers_every_error_variant() {
        let errors = [
            TlsError::ConnectionTimeout {
                duration: Duration::from_secs(1),
                addr: "127.0.0.1:443".parse().unwrap(),
            },
            TlsError::ConnectionRefused {
                addr: "127.0.0.1:443".parse().unwrap(),
            },
            TlsError::TargetUnreachable {
                target: "192.0.2.1:443".to_string(),
                reason: "connection timed out".to_string(),
                timed_out: true,
                handshake_failed: false,
            },
            TlsError::ProbeFailed {
                probe: "pq_client_hello",
                target: "192.0.2.1:443".to_string(),
                reason: "handshake did not complete".to_string(),
            },
            TlsError::DnsResolutionFailed {
                hostname: "example.invalid".to_string(),
                source: io::Error::other("not found"),
            },
            TlsError::ProtocolNotSupported {
                protocol: "TLS 1.0".to_string(),
            },
            TlsError::InvalidHandshake {
                details: "malformed handshake".to_string(),
            },
            TlsError::CertificateError(CertificateValidationError::SelfSigned),
            TlsError::IoError {
                source: io::Error::other("I/O failure"),
            },
            TlsError::HttpError {
                status: 500,
                details: "upstream failure".to_string(),
            },
            TlsError::ParseError {
                message: "invalid input".to_string(),
            },
            TlsError::OpenSslError(openssl::error::ErrorStack::get()),
            TlsError::RequestError(
                reqwest::Client::new()
                    .get("http://[::1")
                    .build()
                    .unwrap_err(),
            ),
            TlsError::UrlParseError(url::Url::parse("http://").unwrap_err()),
            TlsError::StarttlsError {
                protocol: "smtp".to_string(),
                details: "upgrade failed".to_string(),
            },
            TlsError::CipherError {
                message: "unsupported cipher".to_string(),
            },
            TlsError::ConfigError {
                message: "invalid configuration".to_string(),
            },
            TlsError::Timeout {
                duration: Some(Duration::from_secs(1)),
            },
            TlsError::DatabaseError("database failure".to_string()),
            TlsError::UnexpectedResponse {
                details: "unexpected response".to_string(),
            },
            TlsError::ConnectionClosed {
                details: "peer closed".to_string(),
            },
            TlsError::InvalidInput {
                message: "invalid input".to_string(),
            },
            TlsError::SerializationError(serde_json::from_str::<String>("!").unwrap_err()),
            TlsError::Utf8Error(String::from_utf8(vec![0xff]).unwrap_err()),
            TlsError::ParseIntError("invalid".parse::<u16>().unwrap_err()),
            TlsError::FileSystemError {
                path: "test.pem".to_string(),
                source: io::Error::other("file failure"),
            },
            TlsError::MtlsError {
                message: "invalid client identity".to_string(),
            },
            TlsError::PemError(pem::parse("not a PEM block").unwrap_err()),
            TlsError::NoSocketAddresses,
            TlsError::UnreadableStoredJob {
                id: "job-1".to_string(),
                category: "syntax",
            },
            TlsError::NotRun {
                reason: "the target stopped answering".to_string(),
            },
            TlsError::Other("unexpected failure".to_string()),
        ];
        let expected = [
            "connection_timeout",
            "connection_refused",
            "target_unreachable",
            "probe_failed",
            "dns_resolution_failed",
            "protocol_not_supported",
            "invalid_handshake",
            "certificate_validation",
            "io_error",
            "http_error",
            "parse_error",
            "openssl_error",
            "request_error",
            "url_parse_error",
            "starttls_error",
            "cipher_error",
            "configuration_error",
            "timeout",
            "database_error",
            "unexpected_response",
            "connection_closed",
            "invalid_input",
            "serialization_error",
            "utf8_error",
            "integer_parse_error",
            "filesystem_error",
            "mtls_error",
            "pem_error",
            "no_socket_addresses",
            "unreadable_stored_job",
            "not_run",
            "other",
        ];

        for (error, expected_code) in errors.iter().zip(expected) {
            assert_eq!(error.observability_code(), expected_code);
        }
    }

    #[test]
    fn test_utf8_error_conversion() {
        let bytes = vec![0xFF];
        let err = std::str::from_utf8(&bytes).unwrap_err();
        let tls_err: TlsError = err.into();
        assert!(matches!(tls_err, TlsError::ParseError { .. }));
        assert!(tls_err.to_string().contains("UTF-8 string error"));
    }

    #[tokio::test(start_paused = true)]
    async fn test_timeout_conversion_to_timeout() {
        let err = tokio::time::timeout(Duration::from_millis(1), std::future::pending::<()>())
            .await
            .expect_err("timeout should occur");
        let tls_err: TlsError = err.into();
        assert!(matches!(tls_err, TlsError::Timeout { .. }));
    }

    #[test]
    fn test_timeout_display_without_duration_omits_after_clause() {
        let err = TlsError::Timeout { duration: None };
        assert_eq!(err.to_string(), "Operation timed out");
    }

    #[test]
    fn test_timeout_display_with_duration_includes_after_clause() {
        let err = TlsError::Timeout {
            duration: Some(Duration::from_secs(5)),
        };
        assert_eq!(err.to_string(), "Operation timed out after 5s");
    }

    #[test]
    fn handshake_error_conversion_preserves_diagnostic_context() {
        let error: TlsError =
            openssl::ssl::HandshakeError::<()>::SetupFailure(openssl::error::ErrorStack::get())
                .into();

        assert_eq!(error.observability_code(), "invalid_handshake");
        assert!(error.to_string().contains("SSL handshake error"));
    }

    #[tokio::test]
    async fn task_join_error_conversion_preserves_diagnostic_context() {
        let task = tokio::spawn(std::future::pending::<()>());
        task.abort();
        let error: TlsError = task.await.unwrap_err().into();

        assert_eq!(error.observability_code(), "io_error");
        assert!(error.to_string().contains("Task join error"));
    }

    #[test]
    fn csv_into_inner_error_conversion_preserves_io_failure() {
        #[derive(Debug)]
        struct FailingWriter;

        impl io::Write for FailingWriter {
            fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
                Ok(buffer.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::other("fixture flush failure"))
            }
        }

        let mut writer = csv::Writer::from_writer(FailingWriter);
        writer
            .write_record(["buffered until finish"])
            .expect("record should be buffered before final flush");
        let error: TlsError = writer.into_inner().unwrap_err().into();

        assert_eq!(error.observability_code(), "io_error");
        assert!(error.to_string().contains("CSV writer error"));
    }

    #[test]
    fn simple_error_conversions_add_context() {
        let csv_error: TlsError = csv::Error::from(io::Error::other("fixture CSV failure")).into();
        let template_error: TlsError = handlebars::Handlebars::new()
            .render_template("{{#if}}", &serde_json::Value::Null)
            .unwrap_err()
            .into();
        let toml_de_error: TlsError = toml::from_str::<toml::Value>("value = [")
            .unwrap_err()
            .into();
        let toml_ser_error: TlsError = toml::to_string(&42).unwrap_err().into();

        for (error, expected_prefix) in [
            (csv_error, "CSV error:"),
            (template_error, "Template render error:"),
            (toml_de_error, "TOML deserialization error:"),
            (toml_ser_error, "TOML serialization error:"),
        ] {
            assert!(
                matches!(error, TlsError::Other(message) if message.starts_with(expected_prefix))
            );
        }
    }
}
