// Signature Algorithm Enumeration Phase - Tests signature algorithm support
//
// This phase enumerates the signature algorithms supported by the target server
// for certificate verification during the TLS handshake. Signature algorithms
// determine how certificates are validated (RSA, ECDSA, EdDSA) and which hash
// functions are used (SHA-256, SHA-384, SHA-512).
//
// Responsibilities (Single Responsibility Principle):
// - Configure signature algorithm tester
// - Execute signature algorithm enumeration
// - Store signature algorithm results in scan context
//
// Dependencies:
// - SignatureTester (domain logic for signature algorithm testing)
// - ScanRequest (scan configuration)
// - Target (server information)
//
// Signature algorithms tested:
// - RSA with various hash algorithms (SHA-256, SHA-384, SHA-512)
// - ECDSA with various curves (P-256, P-384, P-521)
// - EdDSA (Ed25519, Ed448)
// - Legacy algorithms (RSA-SHA1, RSA-MD5 - deprecated)

use super::{ScanContext, ScanPhase};
use crate::Result;
use crate::application::ScanRequest;
use crate::protocols::signatures::SignatureTester;
use async_trait::async_trait;

/// Signature algorithm enumeration phase
///
/// Tests which signature algorithms are supported by the target server
/// for certificate validation during the TLS handshake. This information
/// is useful for understanding server capabilities and identifying
/// potential compatibility or security issues.
///
/// Configuration sources (from ScanRequest):
/// - Signature enumeration flag (--show-sigs)
/// - Target information (hostname, port, resolved IPs)
pub struct SignaturePhase;

impl SignaturePhase {
    /// Create a new signature algorithm enumeration phase
    pub fn new() -> Self {
        Self
    }
}

impl Default for SignaturePhase {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ScanPhase for SignaturePhase {
    fn name(&self) -> &'static str {
        "Enumerating Signature Algorithms"
    }

    fn should_run(&self, args: &ScanRequest) -> bool {
        // Run if:
        // - Explicit signature enumeration requested (--show-sigs)
        args.scan.ciphers.show_sigs
    }

    async fn execute(&self, context: &mut ScanContext) -> Result<()> {
        // Create signature tester with target
        let tester = SignatureTester::new(context.target())
            .with_sni(context.args.tls.sni_name.clone())
            .with_starttls(
                context.args.starttls_protocol(),
                context.args.starttls.xmpphost.clone(),
            )
            .with_starttls_server_mode(context.args.starttls_server_mode())
            .with_test_all_ips(context.args.network.test_all_ips);

        // Enumerate all supported signature algorithms
        // This tests:
        // 1. RSA signature algorithms (various hash functions)
        // 2. ECDSA signature algorithms (various curves)
        // 3. EdDSA signature algorithms (Ed25519, Ed448)
        // 4. Legacy algorithms (RSA-SHA1, RSA-MD5)
        let signature_results = tester.enumerate_signatures().await?;

        // Store results in context (using new ISP-compliant structure)
        context.results.advanced_mut().signature_algorithms = Some(signature_results);

        Ok(())
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::network::Target;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn test_signature_phase_should_run() {
        let phase = SignaturePhase::new();

        // Test with --show-sigs flag
        let mut args = ScanRequest::default();
        args.scan.ciphers.show_sigs = true;
        assert!(phase.should_run(&args));

        // Test without --show-sigs flag
        let args = ScanRequest::default();
        assert!(!phase.should_run(&args));

        // Test with --all flag (should not enable signature enumeration)
        let mut args = ScanRequest::default();
        args.scan.scope.all = true;
        assert!(!phase.should_run(&args));
    }

    #[test]
    fn test_signature_phase_name() {
        let phase = SignaturePhase::new();
        assert_eq!(phase.name(), "Enumerating Signature Algorithms");
    }

    #[test]
    fn test_signature_phase_default() {
        let phase: SignaturePhase = Default::default();
        assert_eq!(phase.name(), "Enumerating Signature Algorithms");
    }

    #[tokio::test]
    async fn execute_stores_signature_results_from_local_alert_responses() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let address = listener
            .local_addr()
            .expect("listener address should exist");
        let server = tokio::spawn(async move {
            // 11 TLS 1.2 probes, then 14 single-scheme TLS 1.3 probes.
            for _ in 0..25 {
                let (mut stream, _) = listener.accept().await.expect("probe should connect");
                let mut record_header = [0; 5];
                stream
                    .read_exact(&mut record_header)
                    .await
                    .expect("probe should send ClientHello");
                let mut client_hello =
                    vec![0; u16::from_be_bytes([record_header[3], record_header[4]]) as usize];
                stream
                    .read_exact(&mut client_hello)
                    .await
                    .expect("ClientHello record should be complete");
                stream
                    .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
                    .await
                    .expect("alert should be sent");
            }
        });
        let target = Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()])
            .expect("target should be valid");
        let args = Arc::new(ScanRequest::default());
        let mut context = ScanContext::new(target, args, None, None);

        SignaturePhase::new()
            .execute(&mut context)
            .await
            .expect("signature enumeration should complete");
        server.await.expect("local server should finish");

        let result = context
            .results
            .signature_algorithms()
            .expect("phase should store signature results");
        assert_eq!(result.algorithms.len(), 17);
        assert!(
            result
                .algorithms
                .iter()
                .all(|algorithm| !algorithm.supported)
        );
        assert!(!result.inconclusive);
    }
}
