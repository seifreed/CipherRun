// Client CAs Phase - Extracts list of accepted client certificate authorities
//
// This phase extracts the list of Certificate Authorities (CAs) that the
// target server accepts for client certificate authentication. This is
// relevant for servers configured to request or require client certificates
// (mutual TLS / mTLS).
//
// Responsibilities (Single Responsibility Principle):
// - Configure client CA tester
// - Execute client CA enumeration
// - Store client CA list in scan context
//
// Dependencies:
// - ClientCAsTester (domain logic for CA list extraction)
// - ScanRequest (scan configuration)
// - Target (server information)
//
// Information extracted:
// - List of Distinguished Names (DNs) of accepted CAs
// - Number of accepted CAs
// - CA organizational information
// - Whether client certificates are requested vs. required

use super::{ScanContext, ScanPhase};
use crate::Result;
use crate::application::ScanRequest;
use crate::protocols::client_cas::ClientCAsTester;
use async_trait::async_trait;

/// Client CAs enumeration phase
///
/// Extracts the list of Certificate Authorities that the target server
/// accepts for client certificate authentication. This information is
/// only available when the server requests or requires client certificates
/// during the TLS handshake.
///
/// Configuration sources (from ScanRequest):
/// - Client CA enumeration flag (--show-client-cas)
/// - Target information (hostname, port, resolved IPs)
pub struct ClientCasPhase;

impl ClientCasPhase {
    /// Create a new client CAs enumeration phase
    pub fn new() -> Self {
        Self
    }
}

impl Default for ClientCasPhase {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ScanPhase for ClientCasPhase {
    fn name(&self) -> &'static str {
        "Extracting Client CAs List"
    }

    fn should_run(&self, args: &ScanRequest) -> bool {
        // Run on --show-client-cas and in the baseline scan.
        args.should_run_client_cas_phase()
    }

    async fn execute(&self, context: &mut ScanContext) -> Result<()> {
        // Create client CA tester with target
        let tester = ClientCAsTester::new(context.target())
            .with_sni(context.args.tls.sni_name.clone())
            .with_starttls(
                context.args.starttls_protocol(),
                context.args.starttls.xmpphost.clone(),
            )
            .with_starttls_server_mode(context.args.starttls_server_mode());

        // Enumerate accepted client CAs
        // This extracts:
        // 1. List of CA Distinguished Names (DNs)
        // 2. Whether client certificates are required or optional
        // 3. CA organizational information
        let client_cas_results = tester.enumerate_client_cas().await?;
        #[rustfmt::skip]
        tracing::debug!(event_name = "client_cas.phase.completed", client_auth = client_cas_results.client_auth_label(), ca_count = client_cas_results.cas.len(), "Client authentication probed");

        // A server that refuses clients without a certificate lets the
        // simulated clients negotiate, but none of them, holding no
        // certificate, could finish the handshake.
        let advanced = context.results.advanced_mut();
        if client_cas_results.client_certificate_required()
            && let Some(simulations) = advanced.client_simulations.as_mut()
        {
            mark_client_certificate_required(simulations);
        }
        let inconclusive = client_cas_results.inconclusive;
        advanced.client_cas = Some(client_cas_results);

        if inconclusive {
            context.ensure_target_still_answers().await?;
        }
        Ok(())
    }
}

/// Flag every simulation the server answered as needing a client certificate.
fn mark_client_certificate_required(
    simulations: &mut [crate::client_sim::simulator::ClientSimulationResult],
) {
    for simulation in simulations
        .iter_mut()
        .filter(|simulation| simulation.success)
    {
        simulation.client_certificate_required = true;
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::phases::test_scan_context;

    #[test]
    fn test_client_cas_phase_should_run() {
        let phase = ClientCasPhase::new();

        // Test with --show-client-cas flag
        let mut args = ScanRequest::default();
        args.scan.ciphers.show_client_cas = true;
        assert!(phase.should_run(&args));

        // Test without --show-client-cas flag
        let args = ScanRequest::default();
        assert!(!phase.should_run(&args));

        // The baseline scan reports client authentication too.
        let mut args = ScanRequest::default();
        args.scan.scope.all = true;
        assert!(phase.should_run(&args));

        // A focused scan does not.
        args.scan.ciphers.show_sigs = true;
        assert!(!phase.should_run(&args));
    }

    #[test]
    fn test_client_cas_phase_name() {
        let phase = ClientCasPhase::new();
        assert_eq!(phase.name(), "Extracting Client CAs List");
    }

    #[test]
    fn test_client_cas_phase_default() {
        let phase: ClientCasPhase = Default::default();
        assert_eq!(phase.name(), "Extracting Client CAs List");
    }

    #[tokio::test]
    async fn test_execute_stores_client_ca_results() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener.local_addr().expect("local addr").port();
        // Closes every connection after its ClientHello: inconclusive
        // probes from a server that still answers.
        let server = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.expect("probe should connect");
                let mut request = [0u8; 4096];
                let _ = tokio::io::AsyncReadExt::read(&mut socket, &mut request)
                    .await
                    .expect("read client hello");
            }
        });

        let mut args = ScanRequest::default();
        args.scan.ciphers.show_client_cas = true;
        let mut context = test_scan_context(args);
        context.target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().expect("valid loopback address")],
        )
        .expect("loopback target should build");

        ClientCasPhase::new()
            .execute(&mut context)
            .await
            .expect("a server that still answers keeps its inconclusive result");
        server.abort();

        assert!(
            context
                .results
                .advanced
                .as_ref()
                .and_then(|results| results.client_cas.as_ref())
                .is_some_and(|cas| cas.inconclusive)
        );
    }

    /// A server that refuses clients without a certificate turns every
    /// simulation it answered into "client certificate required"; failed
    /// simulations stay failed.
    #[tokio::test]
    async fn a_required_client_certificate_marks_the_answered_simulations() {
        let addr = crate::utils::test_support::spawn_rsa_tls12_server(2, |acceptor| {
            acceptor.set_verify_callback(
                openssl::ssl::SslVerifyMode::PEER
                    | openssl::ssl::SslVerifyMode::FAIL_IF_NO_PEER_CERT,
                |_, _| true,
            );
        });
        let mut context = test_scan_context(ScanRequest::default());
        context.target = crate::utils::test_support::localhost_target(addr.port());
        let simulation = |success| crate::client_sim::simulator::ClientSimulationResult {
            client_name: "Client".to_string(),
            client_id: "client".to_string(),
            success,
            protocol: None,
            cipher: None,
            error: None,
            handshake_time_ms: None,
            alpn: None,
            key_exchange: None,
            forward_secrecy: false,
            certificate_type: None,
            inconclusive: false,
            client_certificate_required: false,
        };
        context.results.advanced_mut().client_simulations =
            Some(vec![simulation(true), simulation(false)]);

        ClientCasPhase::new()
            .execute(&mut context)
            .await
            .expect("probe should run");

        let advanced = context.results.advanced.as_ref().expect("advanced results");
        assert!(
            advanced
                .client_cas
                .as_ref()
                .is_some_and(|cas| cas.client_certificate_required())
        );
        let marked: Vec<bool> = advanced
            .client_simulations
            .as_ref()
            .expect("simulations")
            .iter()
            .map(|simulation| simulation.client_certificate_required)
            .collect();
        assert_eq!(marked, [true, false]);
    }
}
