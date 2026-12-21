// GREASE (Generate Random Extensions And Sustain Extensibility) Testing
// RFC 8701 - Tests server tolerance for reserved GREASE values

mod client_hello;

use crate::Result;
use crate::constants::TLS_HANDSHAKE_TIMEOUT;
use crate::utils::insecure_tls::NoCertVerifier;
use crate::utils::network::Target;
use serde::{Deserialize, Serialize};
use std::fmt::Display;
use std::future::Future;
use std::sync::Arc;
use tokio::time::{Duration, timeout};

/// GREASE values per RFC 8701
/// These are reserved values that servers MUST ignore
pub const GREASE_CIPHER_SUITES: &[u16] = &[
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA, 0xBABA,
    0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
];

pub const GREASE_EXTENSIONS: &[u16] = &[
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA, 0xBABA,
    0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
];

pub const GREASE_SUPPORTED_GROUPS: &[u16] = &[
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA, 0xBABA,
    0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
];

/// GREASE test result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GreaseResult {
    pub tolerates_grease: bool,
    pub inconclusive: bool,
    pub direct_grease_test_performed: bool,
    pub issues: Vec<String>,
    pub details: Vec<String>,
    pub tests_performed: Vec<String>,
}

/// GREASE test outcome
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GreaseTestOutcome {
    Tolerated,
    Rejected,
    Inconclusive(String),
}

impl GreaseTestOutcome {
    pub(super) fn merge(self, next: Self) -> Self {
        match (&self, next) {
            (Self::Rejected, _) => self,
            (_, Self::Rejected) => Self::Rejected,
            (Self::Inconclusive(_), _) => self,
            (_, inconclusive @ Self::Inconclusive(_)) => inconclusive,
            _ => Self::Tolerated,
        }
    }
}

/// GREASE tester
///
/// Tests if a server properly handles unknown/reserved TLS extensions and values.
/// Servers should ignore unknown extensions gracefully as per RFC 8701.
///
/// GREASE values are reserved values that should be ignored:
/// - Cipher suites: 0x0A0A, 0x1A1A, 0x2A2A, etc.
/// - Extensions: 0x0A0A, 0x1A1A, 0x2A2A, etc.
/// - Supported groups: 0x0A0A, 0x1A1A, 0x2A2A, etc.
pub struct GreaseTester {
    target: Target,
    sni_hostname: Option<String>,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_hostname: Option<String>,
    starttls_server_mode: bool,
    test_all_ips: bool,
}

impl GreaseTester {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            sni_hostname: None,
            starttls: None,
            starttls_hostname: None,
            starttls_server_mode: false,
            test_all_ips: false,
        }
    }

    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni_hostname = sni;
        self
    }

    /// Configure STARTTLS negotiation before each GREASE probe.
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
    pub(super) async fn starttls_connect(
        &self,
        addr: std::net::SocketAddr,
        connect_timeout: Duration,
    ) -> Result<tokio::net::TcpStream> {
        crate::utils::network::connect_with_starttls_target(
            addr,
            connect_timeout,
            self.starttls,
            &self.target,
            self.starttls_hostname.as_deref(),
            self.starttls_server_mode,
        )
        .await
    }

    pub fn with_test_all_ips(mut self, test_all_ips: bool) -> Self {
        self.test_all_ips = test_all_ips;
        self
    }

    pub(super) fn probe_addrs(&self) -> Result<Vec<std::net::SocketAddr>> {
        crate::utils::target_addrs::socket_addrs_for_probe(&self.target, self.test_all_ips)
    }

    /// Test server GREASE tolerance using raw TLS ClientHello injection
    pub async fn test(&self) -> Result<GreaseResult> {
        let mut result = GreaseResult {
            tolerates_grease: false,
            inconclusive: false,
            direct_grease_test_performed: false,
            issues: Vec::new(),
            details: Vec::new(),
            tests_performed: Vec::new(),
        };

        // Baseline connection with standard ClientHello
        match self.test_baseline_connection().await {
            Ok(()) => {
                result
                    .details
                    .push("✓ Baseline connection successful".to_string());
            }
            Err(e) => {
                result.inconclusive = true;
                result
                    .issues
                    .push(format!("Baseline connection error: {}", e));
                return Ok(result);
            }
        }

        // Run each GREASE category test
        self.record_grease_test(
            &mut result,
            "GREASE cipher suites",
            self.test_grease_cipher_suites().await,
        );
        self.record_grease_test(
            &mut result,
            "GREASE extensions",
            self.test_grease_extensions().await,
        );
        self.record_grease_test(
            &mut result,
            "GREASE supported groups",
            self.test_grease_supported_groups().await,
        );
        self.record_grease_test(
            &mut result,
            "Combined GREASE test",
            self.test_combined_grease().await,
        );

        Self::finalize_grease_result(&mut result);

        Ok(result)
    }

    fn finalize_grease_result(result: &mut GreaseResult) {
        if !result.direct_grease_test_performed {
            result.tolerates_grease = false;
            result.inconclusive = true;
            result
                .issues
                .push("No GREASE tests were performed".to_string());
            return;
        }

        let rejected_count = result
            .issues
            .iter()
            .filter(|i| i.contains("rejected") || i.contains("violates"))
            .count();

        let tolerated_count = result
            .details
            .iter()
            .filter(|d| d.starts_with("✓ Server tolerates "))
            .count();

        let inconclusive_count = result
            .details
            .iter()
            .filter(|d| {
                d.contains("test inconclusive") || d.contains("encountered a connection error")
            })
            .count()
            + result
                .tests_performed
                .iter()
                .filter(|t| t.contains("(error:"))
                .count();

        if rejected_count > 0 {
            result.tolerates_grease = false;
            result.inconclusive = false;
        } else if inconclusive_count > 0 {
            result.tolerates_grease = false;
            result.inconclusive = true;
        } else if tolerated_count > 0 {
            result.tolerates_grease = true;
            result.inconclusive = false;
        } else {
            result.tolerates_grease = false;
            result.inconclusive = true;
        }
    }

    /// Record the outcome of a single GREASE category test into the result.
    fn record_grease_test(
        &self,
        result: &mut GreaseResult,
        test_name: &str,
        outcome: Result<GreaseTestOutcome>,
    ) {
        match outcome {
            Ok(test_result) => {
                result.tests_performed.push(test_name.to_string());
                result.direct_grease_test_performed = true;
                match test_result {
                    GreaseTestOutcome::Tolerated => {
                        result
                            .details
                            .push(format!("✓ Server tolerates {}", test_name.to_lowercase()));
                    }
                    GreaseTestOutcome::Rejected => {
                        result.issues.push(format!(
                            "Server rejected {} (violates RFC 8701)",
                            test_name.to_lowercase()
                        ));
                    }
                    GreaseTestOutcome::Inconclusive(reason) => {
                        result
                            .details
                            .push(format!("{} test inconclusive: {}", test_name, reason));
                    }
                }
            }
            Err(e) => {
                result
                    .tests_performed
                    .push(format!("{} (error: {})", test_name, e));
                result.direct_grease_test_performed = true;
                result.details.push(format!(
                    "{} test encountered a connection error: {}",
                    test_name, e
                ));
            }
        }
    }

    /// Test baseline TLS connection (no GREASE)
    async fn test_baseline_connection(&self) -> Result<()> {
        let mut last_error = None;
        for addr in self.probe_addrs()? {
            match self.test_baseline_connection_addr(addr).await {
                Ok(()) => return Ok(()),
                Err(e) => last_error = Some(e.to_string()),
            }
        }
        Err(crate::TlsError::Other(format!(
            "GREASE baseline failed for all addresses{}",
            last_error
                .map(|e| format!("; last error: {e}"))
                .unwrap_or_default()
        )))
    }

    async fn test_baseline_connection_addr(&self, addr: std::net::SocketAddr) -> Result<()> {
        let stream = self.starttls_connect(addr, TLS_HANDSHAKE_TIMEOUT).await?;

        crate::utils::insecure_tls::ensure_ring_provider();
        let config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
            .with_no_client_auth();

        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));

        let sni_host = crate::utils::network::sni_hostname_for_target(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        )
        .unwrap_or_else(|| self.target.hostname.clone());
        let server_name = crate::utils::network::server_name_for_hostname(&sni_host)?;

        await_baseline_handshake(
            connector.connect(server_name, stream),
            Duration::from_secs(10),
        )
        .await
        .map(|_| ())
    }

    /// Generate comprehensive GREASE report
    pub async fn get_comprehensive_report(&self) -> Result<GreaseReport> {
        let grease_result = self.test().await?;
        let recommendations = self.generate_recommendations(&grease_result);

        Ok(GreaseReport {
            grease_result,
            recommendations,
        })
    }

    /// Generate recommendations
    fn generate_recommendations(&self, result: &GreaseResult) -> Vec<String> {
        let mut recommendations = Vec::new();

        if result.inconclusive {
            recommendations.push(
                "GREASE tolerance could not be determined; results are inconclusive".to_string(),
            );
        } else if result.direct_grease_test_performed && result.tolerates_grease {
            recommendations.push(
                "✓ Server properly implements TLS extensibility (RFC 8701 compliant)".to_string(),
            );
        } else if result.direct_grease_test_performed && !result.tolerates_grease {
            recommendations
                .push("Server should properly handle GREASE values per RFC 8701".to_string());
            recommendations.push(
                "Update TLS implementation to ignore unknown cipher suites, extensions, and supported groups".to_string(),
            );
        }

        if !result.issues.is_empty() {
            recommendations.push(
                "Address the identified issues to improve TLS implementation robustness"
                    .to_string(),
            );
        }

        recommendations
    }
}

async fn await_baseline_handshake<T, E, F>(future: F, timeout_duration: Duration) -> Result<T>
where
    F: Future<Output = std::result::Result<T, E>>,
    E: Display,
{
    match timeout(timeout_duration, future).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(crate::TlsError::InvalidHandshake {
            details: format!("GREASE baseline TLS handshake failed: {error}"),
        }),
        Err(_) => Err(crate::TlsError::Timeout {
            duration: Some(timeout_duration),
        }),
    }
}

/// Comprehensive GREASE report
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GreaseReport {
    pub grease_result: GreaseResult,
    pub recommendations: Vec<String>,
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "tests.rs"]
mod tests;
