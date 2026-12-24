use super::{ClientSimulationResult, ScannerFormatter};
use colored::Colorize;
impl<'a> ScannerFormatter<'a> {
    /// Display client simulation results
    pub fn display_client_simulation_results(&self, results: &[ClientSimulationResult]) {
        self.print_section("Client Simulation:", 50);

        let mut successful = 0;
        let mut failed = 0;
        let mut inconclusive = 0;

        for result in results {
            if result.is_success() {
                successful += 1;
                self.display_successful_client_sim(result);
            } else if result.inconclusive {
                inconclusive += 1;
                self.display_inconclusive_client_sim(result);
            } else {
                failed += 1;
                self.display_failed_client_sim(result);
            }
        }

        let certificate_required = results
            .iter()
            .any(|result| result.client_certificate_note().is_some());
        self.display_client_sim_totals(
            results.len(),
            successful,
            failed,
            inconclusive,
            certificate_required,
        );
    }

    /// Display successful client simulation
    fn display_successful_client_sim(&self, result: &ClientSimulationResult) {
        let handshake_time = result
            .handshake_time_ms
            .map(|ms| format!(" ({}ms)", ms))
            .unwrap_or_default();

        let alpn = result
            .alpn
            .as_deref()
            .map(|alpn| format!(" / ALPN {alpn}"))
            .unwrap_or_default();

        let note = result
            .client_certificate_note()
            .map(|note| format!(" - {}", note.yellow()))
            .unwrap_or_default();
        println!(
            "  {} {} - {} / {}{}{}{}",
            "✓".green(),
            result.client_name.cyan(),
            result
                .protocol
                .as_ref()
                .map(|p| p.to_string())
                .unwrap_or_default(),
            result.cipher.as_ref().unwrap_or(&"Unknown".to_string()),
            alpn,
            note,
            handshake_time.dimmed()
        );
    }

    /// Display failed client simulation
    fn display_failed_client_sim(&self, result: &ClientSimulationResult) {
        println!(
            "  {} {} - {}",
            "✗".red(),
            result.client_name.cyan(),
            result
                .error
                .as_ref()
                .unwrap_or(&"Connection failed".to_string())
                .red()
        );
    }

    /// Display a simulation the rustls simulator could not emulate faithfully
    fn display_inconclusive_client_sim(&self, result: &ClientSimulationResult) {
        let reason = result.error.as_deref().unwrap_or("Inconclusive");
        println!(
            "  {} {} - {}",
            "?".yellow(),
            result.client_name.cyan(),
            reason.yellow()
        );
    }

    /// Display client simulation totals
    fn display_client_sim_totals(
        &self,
        total: usize,
        successful: usize,
        failed: usize,
        inconclusive: usize,
        certificate_required: bool,
    ) {
        println!("\n{}", self.divider(50));
        println!(
            "  Total: {} | {} Successful | {} Failed | {} Inconclusive",
            total,
            successful.to_string().green(),
            failed.to_string().red(),
            inconclusive.to_string().yellow()
        );

        if certificate_required {
            println!(
                "\n  {}",
                "! The server requires a client certificate: clients without one cannot complete the handshake"
                    .yellow()
                    .bold()
            );
        } else if successful == total {
            println!(
                "\n{}",
                "  ✓ All clients can connect successfully!".green().bold()
            );
        } else if failed == total {
            println!("\n{}", "  ✗ No clients can connect!".red().bold());
        }
    }
}
