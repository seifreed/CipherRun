// Client Simulation Phase - Tests TLS client compatibility
//
// This phase simulates connections from popular clients (browsers, operating
// systems, mobile devices) to assess compatibility and identify which clients
// can successfully connect to the target server.
//
// Responsibilities (Single Responsibility Principle):
// - Configure client simulator
// - Execute popular client simulations
// - Store client simulation results in scan context
//
// Dependencies:
// - ClientSimulator (domain logic for client simulation)
// - ScanRequest (scan configuration)
// - Target (server information)
//
// Client types simulated:
// - Modern browsers (Chrome, Firefox, Safari, Edge)
// - Legacy browsers (IE 11, old mobile browsers)
// - Operating systems (Windows, macOS, Linux, iOS, Android)
// - API clients (curl, wget, Java, Python)

use super::{ScanContext, ScanPhase};
use crate::Result;
use crate::application::ScanRequest;
use crate::client_sim::profile_limits::ValidatedChain;
use crate::client_sim::simulator::ClientSimulator;
use async_trait::async_trait;

/// Client simulation phase
///
/// Simulates connections from various popular TLS clients to determine
/// which clients can successfully connect to the target server. This helps
/// identify compatibility issues with legacy clients or modern security
/// requirements.
///
/// Configuration sources (from ScanRequest):
/// - Explicit client simulation flag (-c/--client-simulation)
/// - Baseline scan policy enables implicit client simulation
/// - Target information (hostname, port, resolved IPs)
pub struct ClientSimPhase;

impl ClientSimPhase {
    /// Create a new client simulation phase
    pub fn new() -> Self {
        Self
    }
}

impl Default for ClientSimPhase {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ScanPhase for ClientSimPhase {
    fn name(&self) -> &'static str {
        "Simulating Client Connections"
    }

    fn should_run(&self, args: &ScanRequest) -> bool {
        // Run if:
        // - Explicit client simulation requested
        // - Baseline scan policy enables implicit client simulation
        args.should_run_client_simulation_phase()
    }

    async fn execute(&self, context: &mut ScanContext) -> Result<()> {
        // Create client simulator with target
        let simulator = ClientSimulator::new(context.target())
            .with_starttls(
                context.args.starttls_protocol(),
                context.args.starttls.xmpphost.clone(),
            )
            .with_starttls_server_mode(context.args.starttls_server_mode())
            .with_sni(context.args.tls.sni_name.clone())
            .with_non_http_service(context.args.http.non_http_service)
            .with_timeouts(
                context.adaptive.connect_timeout(),
                context.adaptive.socket_timeout(),
            )
            .with_validated_chains(ValidatedChain::of_scan(&context.results))
            .with_liveness_check(context.liveness_check());

        // Simulate popular clients for faster scanning
        // This tests a representative sample of:
        // - Modern browsers (latest Chrome, Firefox, Safari)
        // - Legacy browsers (IE 11, old Android)
        // - Mobile devices (iOS, Android)
        // - API clients (curl, Java, Python)
        let simulation_results = simulator.simulate_popular_clients().await?;

        let inconclusive = simulation_results.iter().any(|result| result.inconclusive);
        // Store results in context (using new ISP-compliant structure)
        context.results.advanced_mut().client_simulations = Some(simulation_results);

        // The simulations already found the target gone.
        if let Some(error) = simulator.take_lost_target() {
            return Err(error);
        }
        if inconclusive {
            context.ensure_target_still_answers().await?;
        }
        Ok(())
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn client_simulations_stop_once_the_target_went_silent() {
        // Regression: each simulation timed out in turn (70 s against a local tarpit) before the end-of-phase recheck.
        let (addr, accepted, server) = crate::utils::test_support::spawn_tarpit().await;
        let mut context = crate::utils::test_support::tarpit_scan_context(addr);

        let error = ClientSimPhase::new()
            .execute(&mut context)
            .await
            .expect_err("a target that went silent leaves the phase incomplete");
        server.abort();

        assert!(error.to_string().contains("stopped answering"), "{error}");
        assert!(context.target_lost());
        assert!(
            context
                .results
                .advanced
                .as_ref()
                .and_then(|advanced| advanced.client_simulations.as_ref())
                .is_some(),
            "the results gathered before the target was found gone are kept"
        );
        let connections = accepted.load(std::sync::atomic::Ordering::SeqCst);
        assert!(connections <= 4, "{connections} connections");
    }
    use crate::utils::network::Target;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use tokio::net::TcpListener;

    #[test]
    fn test_client_sim_phase_should_run() {
        let phase = ClientSimPhase::new();

        // Test with baseline
        let mut args = ScanRequest::default();
        args.scan.scope.all = true;
        assert!(phase.should_run(&args));

        // Test with explicit client simulation and baseline disabled
        let mut args = ScanRequest::default();
        args.scan.scope.all = false;
        args.fingerprint.client_simulation = true;
        assert!(phase.should_run(&args));

        // Specific-focus scans should not implicitly enable client simulation.
        let mut args = ScanRequest::default();
        args.scan.scope.all = true;
        args.scan.ciphers.show_sigs = true;
        assert!(!phase.should_run(&args));

        // Test without --all flag
        let args = ScanRequest::default();
        assert!(!phase.should_run(&args));

        // Test with target but no --all
        let args = ScanRequest {
            target: Some("example.com".to_string()),
            ..Default::default()
        };
        assert!(!phase.should_run(&args));
    }

    #[test]
    fn test_client_sim_phase_name() {
        let phase = ClientSimPhase::new();
        assert_eq!(phase.name(), "Simulating Client Connections");
    }

    #[test]
    fn test_client_sim_phase_default() {
        let phase: ClientSimPhase = Default::default();
        assert_eq!(phase.name(), "Simulating Client Connections");
    }

    #[tokio::test]
    async fn execute_stores_results_when_local_target_rejects_simulations() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let port = listener
            .local_addr()
            .expect("listener should have an address")
            .port();
        drop(listener);

        let target = Target::with_ips(
            "127.0.0.1".to_string(),
            port,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .expect("localhost target should be valid");
        let mut context = ScanContext::new(target, Arc::new(ScanRequest::default()), None, None);

        ClientSimPhase::new()
            .execute(&mut context)
            .await
            .expect_err("a target that no longer answers leaves the phase incomplete");

        let results = context
            .results
            .client_simulations()
            .expect("phase should store its simulation results");
        // The recheck after two unanswered simulations finds the target gone,
        // so the other three are not run.
        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|result| !result.success));
    }

    #[tokio::test]
    async fn execute_applies_the_configured_socket_timeout_to_each_handshake() {
        // Accepts every connection and never answers the ClientHello.
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let port = listener.local_addr().expect("listener address").port();
        let held = tokio::spawn(async move {
            let mut sockets = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                sockets.push(socket);
            }
        });
        let target = Target::with_ips(
            "127.0.0.1".to_string(),
            port,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .expect("localhost target should be valid");
        let mut args = ScanRequest::default();
        args.connection.socket_timeout = Some(1);
        let mut context = ScanContext::new(target, Arc::new(args), None, None);

        let started = std::time::Instant::now();
        ClientSimPhase::new()
            .execute(&mut context)
            .await
            .expect_err("a target that never answers leaves the phase incomplete");
        held.abort();

        let results = context
            .results
            .client_simulations()
            .expect("phase should store its simulation results");
        // The recheck after two unanswered simulations finds the target gone,
        // so the other three are not run.
        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|result| !result.success));
        // Five handshakes at the default 5 s took 25 s.
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn execute_sends_sni_override_in_simulated_client_hello() {
        use crate::vulnerabilities::test_support::{sni_capture_target, spawn_sni_capture};

        let (addr, captured) = spawn_sni_capture().await;
        let mut args = ScanRequest::default();
        args.tls.sni_name = Some("vhost.example.test".to_string());
        let mut context = ScanContext::new(sni_capture_target(addr), Arc::new(args), None, None);

        ClientSimPhase::new()
            .execute(&mut context)
            .await
            .expect_err("the capture server answers one probe, then stops listening");

        assert_eq!(
            captured
                .await
                .expect("capture task should finish")
                .as_deref(),
            Some("vhost.example.test")
        );
    }

    #[tokio::test]
    async fn ip_literal_target_without_override_sends_no_sni() {
        use crate::vulnerabilities::test_support::spawn_sni_capture;

        let (addr, captured) = spawn_sni_capture().await;
        let target = Target::with_ips("127.0.0.1".to_string(), addr.port(), vec![addr.ip()])
            .expect("localhost target should be valid");
        let mut context = ScanContext::new(target, Arc::new(ScanRequest::default()), None, None);

        ClientSimPhase::new()
            .execute(&mut context)
            .await
            .expect_err("the capture server answers one probe, then stops listening");

        assert_eq!(captured.await.expect("capture task should finish"), None);
    }
}
