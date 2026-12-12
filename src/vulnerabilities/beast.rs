// BEAST (Browser Exploit Against SSL/TLS) Vulnerability Test
// CVE-2011-3389
//
// BEAST exploits a weakness in CBC mode cipher suites in TLS 1.0 and earlier.
// It allows an attacker to decrypt HTTPS cookies by exploiting the predictable
// Initialization Vector (IV) in CBC mode.

use crate::Result;
use crate::constants::TLS_HANDSHAKE_TIMEOUT;
use crate::utils::network::Target;

mod result;

pub use result::BeastTestResult;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BeastProbeStatus {
    Supported,
    NotSupported,
    Inconclusive,
}

impl BeastProbeStatus {
    fn is_supported(self) -> bool {
        matches!(self, Self::Supported)
    }

    fn is_inconclusive(self) -> bool {
        matches!(self, Self::Inconclusive)
    }
}

fn classify_handshake_error(error: &str) -> BeastProbeStatus {
    let error = error.to_ascii_lowercase();
    if error.contains("unexpected eof")
        || error.contains("connection reset")
        || error.contains("reset by peer")
        || error.contains("connection refused")
        || error.contains("timed out")
        || error.contains("timeout")
        || error.contains("closed")
        || error.contains("no protocols available")
        || error.contains("shutdown while in init")
        || error.contains("errno=54")
    {
        BeastProbeStatus::Inconclusive
    } else {
        BeastProbeStatus::NotSupported
    }
}

fn ssl3_setup_inconclusive() -> BeastProbeStatus {
    BeastProbeStatus::Inconclusive
}

/// BEAST vulnerability tester
pub struct BeastTester {
    target: Target,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_server_mode: bool,
    starttls_hostname: Option<String>,
}

impl BeastTester {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            starttls: None,
            starttls_server_mode: false,
            starttls_hostname: None,
        }
    }

    /// Configure STARTTLS negotiation before each BEAST probe.
    pub fn with_starttls(
        mut self,
        protocol: Option<crate::starttls::StarttlsProtocol>,
        hostname: Option<String>,
        server_mode: bool,
    ) -> Self {
        self.starttls = protocol;
        self.starttls_hostname = hostname;
        self.starttls_server_mode = server_mode;
        self
    }

    /// Connect, upgrading via STARTTLS first for plaintext-first services.
    async fn starttls_connect(
        &self,
        addr: std::net::SocketAddr,
        timeout: std::time::Duration,
    ) -> Result<tokio::net::TcpStream> {
        crate::utils::network::connect_with_starttls_target(
            addr,
            timeout,
            self.starttls,
            &self.target,
            self.starttls_hostname.as_deref(),
            self.starttls_server_mode,
        )
        .await
    }

    /// Test for BEAST vulnerability
    pub async fn test(&self) -> Result<BeastTestResult> {
        // BEAST affects TLS 1.0 and SSL 3.0 with CBC ciphers
        let tls10_cbc = self.test_tls10_cbc().await?;
        let ssl3_cbc = self.test_ssl3_cbc().await?;

        Ok(BeastTestResult::from_probe_statuses(tls10_cbc, ssl3_cbc))
    }

    /// Test for TLS 1.0 with CBC ciphers
    async fn test_tls10_cbc(&self) -> Result<BeastProbeStatus> {
        use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};

        let addr = self
            .target
            .socket_addrs()
            .first()
            .copied()
            .ok_or(crate::TlsError::NoSocketAddresses)?;

        // Try to connect with TLS 1.0 and CBC cipher
        let stream = match self.starttls_connect(addr, TLS_HANDSHAKE_TIMEOUT).await {
            Ok(s) => s,
            Err(_) => return Ok(BeastProbeStatus::Inconclusive),
        };

        let std_stream =
            crate::utils::network::into_blocking_std_stream(stream, TLS_HANDSHAKE_TIMEOUT)?;

        let (hostname, use_sni) =
            crate::utils::network::openssl_hostname_and_sni(&self.target.hostname, None);
        crate::utils::task::spawn_blocking_with_current_span(move || -> Result<BeastProbeStatus> {
            let mut builder = SslConnector::builder(SslMethod::tls())?;
            // Certificate validity is irrelevant to whether the server accepts a
            // TLS 1.0 CBC cipher; a verifying connector would false-negative on
            // bad-cert hosts by failing the handshake at cert validation.
            builder.set_verify(SslVerifyMode::NONE);
            builder.set_min_proto_version(Some(SslVersion::TLS1))?;
            builder.set_max_proto_version(Some(SslVersion::TLS1))?;

            // Try CBC cipher
            builder.set_cipher_list("AES128-SHA:AES256-SHA:DES-CBC3-SHA")?;

            let connector = builder.build();
            match connector
                .configure()?
                .use_server_name_indication(use_sni)
                .connect(&hostname, std_stream)
            {
                Ok(_) => Ok(BeastProbeStatus::Supported),
                Err(e) => Ok(classify_handshake_error(&e.to_string())),
            }
        })
        .await
        .map_err(|e| crate::TlsError::Other(format!("Spawn blocking failed: {e}")))?
    }

    /// Test for SSL 3.0 with CBC ciphers
    /// Modern OpenSSL versions may not support SSL3, so we handle this gracefully
    async fn test_ssl3_cbc(&self) -> Result<BeastProbeStatus> {
        use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};

        let addr = self
            .target
            .socket_addrs()
            .first()
            .copied()
            .ok_or(crate::TlsError::NoSocketAddresses)?;

        let stream = match self.starttls_connect(addr, TLS_HANDSHAKE_TIMEOUT).await {
            Ok(s) => s,
            Err(_) => return Ok(BeastProbeStatus::Inconclusive),
        };

        let std_stream =
            crate::utils::network::into_blocking_std_stream(stream, TLS_HANDSHAKE_TIMEOUT)?;

        let (hostname, use_sni) =
            crate::utils::network::openssl_hostname_and_sni(&self.target.hostname, None);
        crate::utils::task::spawn_blocking_with_current_span(move || -> Result<BeastProbeStatus> {
            let mut builder = SslConnector::builder(SslMethod::tls())?;
            // Certificate validity is irrelevant to CBC cipher support over SSL 3.0;
            // without this a bad-cert host would false-negative.
            builder.set_verify(SslVerifyMode::NONE);

            // Try to set SSL 3.0 - this may fail on modern OpenSSL versions
            // that have SSL 3.0 disabled at compile time
            if builder
                .set_min_proto_version(Some(SslVersion::SSL3))
                .is_err()
            {
                // SSL 3.0 is not supported by this OpenSSL build
                // This means we cannot test SSL 3.0, so the probe stays
                // inconclusive instead of claiming the server is safe.
                tracing::debug!(
                    event_name = "vulnerability.beast.ssl3_probe.unsupported",
                    outcome = "inconclusive",
                    reason = "openssl_protocol_configuration_failed",
                    "OpenSSL cannot configure SSL 3.0 for the BEAST probe"
                );
                return Ok(ssl3_setup_inconclusive());
            }

            if builder
                .set_max_proto_version(Some(SslVersion::SSL3))
                .is_err()
            {
                tracing::debug!(
                    event_name = "vulnerability.beast.ssl3_probe.unsupported",
                    outcome = "inconclusive",
                    reason = "openssl_protocol_configuration_failed",
                    "OpenSSL cannot configure SSL 3.0 for the BEAST probe"
                );
                return Ok(ssl3_setup_inconclusive());
            }

            builder.set_cipher_list("AES128-SHA:AES256-SHA:DES-CBC3-SHA")?;

            let connector = builder.build();
            match connector
                .configure()?
                .use_server_name_indication(use_sni)
                .connect(&hostname, std_stream)
            {
                Ok(_) => Ok(BeastProbeStatus::Supported),
                Err(e) => {
                    // Check if error is due to SSL 3.0 being disabled
                    let err_str = e.to_string().to_lowercase();
                    if err_str.contains("no protocols available") {
                        Ok(BeastProbeStatus::Inconclusive)
                    } else if err_str.contains("ssl3") || err_str.contains("version") {
                        // SSL 3.0 not supported - treat as not vulnerable
                        tracing::debug!(
                            event_name = "vulnerability.beast.ssl3_probe.unsupported",
                            outcome = "not_supported",
                            "SSL 3.0 connection failed; protocol is likely unsupported"
                        );
                        Ok(BeastProbeStatus::NotSupported)
                    } else {
                        // Other error - server might not support SSL 3.0
                        Ok(classify_handshake_error(&err_str))
                    }
                }
            }
        })
        .await
        .map_err(|e| crate::TlsError::Other(format!("Spawn blocking failed: {e}")))?
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::vulnerabilities::test_support::{localhost_target, spawn_dummy_server};

    #[test]
    fn handshake_error_classification_covers_recoverable_network_failures() {
        for error in [
            "unexpected EOF",
            "connection reset",
            "reset by peer",
            "connection refused",
            "timed out",
            "timeout",
            "closed",
            "no protocols available",
            "shutdown while in init",
            "errno=54",
        ] {
            assert_eq!(
                classify_handshake_error(error),
                BeastProbeStatus::Inconclusive,
                "{error}"
            );
        }

        assert_eq!(
            classify_handshake_error("alert handshake failure"),
            BeastProbeStatus::NotSupported
        );
    }

    #[test]
    fn test_beast_result_creation() {
        let result = BeastTestResult::from_probe_statuses(
            BeastProbeStatus::Supported,
            BeastProbeStatus::NotSupported,
        );
        assert!(result.vulnerable);
        assert!(result.tls10_cbc_supported);
    }

    #[test]
    fn starttls_configuration_is_preserved_for_probe_connections() {
        let tester = BeastTester::new(localhost_target(443)).with_starttls(
            Some(crate::starttls::StarttlsProtocol::SMTP),
            Some("mail.example.test".to_string()),
            true,
        );

        assert_eq!(
            tester.starttls,
            Some(crate::starttls::StarttlsProtocol::SMTP)
        );
        assert_eq!(
            tester.starttls_hostname.as_deref(),
            Some("mail.example.test")
        );
        assert!(tester.starttls_server_mode);
    }

    #[tokio::test]
    async fn test_beast_inconclusive_on_dummy_server() {
        let addr = spawn_dummy_server(5).await;
        let target = localhost_target(addr.port());

        let tester = BeastTester::new(target);
        let result = tester.test().await.unwrap();
        assert!(!result.vulnerable);
        assert!(result.inconclusive);
        assert!(result.details.to_ascii_lowercase().contains("inconclusive"));
    }

    #[tokio::test]
    async fn test_beast_connection_refused_is_inconclusive() {
        let tester = BeastTester::new(localhost_target(1));

        let result = tester
            .test()
            .await
            .expect("connection failure should produce an inconclusive result");

        assert!(!result.vulnerable);
        assert!(result.inconclusive);
        assert!(!result.tls10_cbc_supported);
        assert!(!result.ssl3_cbc_supported);
    }

    #[test]
    fn test_beast_result_details_contains_tls() {
        let result = BeastTestResult::from_probe_statuses(
            BeastProbeStatus::Supported,
            BeastProbeStatus::NotSupported,
        );

        assert!(result.details.contains("TLS 1.0"));
    }

    #[test]
    fn test_beast_result_details_not_vulnerable_text() {
        let result = BeastTestResult::from_probe_statuses(
            BeastProbeStatus::NotSupported,
            BeastProbeStatus::NotSupported,
        );
        assert!(result.details.contains("Not vulnerable"));
        assert!(!result.vulnerable);
    }

    #[test]
    fn test_ssl3_setup_failure_is_inconclusive() {
        assert_eq!(ssl3_setup_inconclusive(), BeastProbeStatus::Inconclusive);
    }
}
