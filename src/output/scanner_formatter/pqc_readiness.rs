use super::super::ScannerFormatter;
use crate::pqc::{MlDsaChainProjection, PqcLevel, PqcReadinessAssessment};
use colored::Colorize;
impl<'a> ScannerFormatter<'a> {
    pub fn display_pqc_readiness_results(&self, assessment: &PqcReadinessAssessment) {
        self.print_section("Post-Quantum Cryptography Readiness:", 50);

        self.display_pqc_score(assessment.score, &assessment.level);

        if assessment.hndl_risk {
            println!(
                "\n  {} Harvest-Now-Decrypt-Later (HNDL) risk detected",
                "!".red().bold()
            );
            println!(
                "    {}",
                "Adversaries capturing traffic today can decrypt it once a quantum computer exists.".red()
            );
        }

        if !assessment.pq_safe_groups.is_empty() {
            println!("\n  PQC-safe key exchange groups:");
            for group in &assessment.pq_safe_groups {
                println!("    {} {}", "+".green().bold(), group.green());
            }
        }

        if let Some(projection) = &assessment.chain_size_projection {
            self.display_ml_dsa_chain_projection(projection);
        }

        if let Some(dnssec) = &assessment.dnssec {
            self.display_dnssec_results(dnssec);
        }

        if let Some(tolerance) = &assessment.client_hello_tolerance {
            self.display_client_hello_tolerance(tolerance);
        }

        self.display_pqc_recommendations(assessment);
    }

    fn display_ml_dsa_chain_projection(&self, p: &MlDsaChainProjection) {
        println!("\n  ML-DSA certificate chain projection (FIPS 204):");
        if p.leaf_already_pqc {
            println!(
                "    {}",
                "Leaf certificate already uses an ML-DSA/composite key".green()
            );
        }
        println!(
            "    Chain (DER):           {} B -> {} B (+{:.1}%)",
            p.current_chain_bytes, p.projected_chain_bytes, p.chain_increase_percent
        );
        let current_cv = p
            .current_certificate_verify_signature_bytes
            .map_or_else(|| "unknown".to_string(), |b| format!("{b} B"));
        println!(
            "    CertificateVerify sig: {} -> {} B",
            current_cv, p.projected_certificate_verify_signature_bytes
        );
        println!(
            "    Auth data (TLS 1.3):   {} B -> {} B (+{:.1}%)",
            p.current_auth_bytes, p.projected_auth_bytes, p.auth_increase_percent
        );
        println!("    Per certificate:");
        for cert in &p.certificates {
            println!(
                "      {}: {} -> {} (signed {}), {} B -> {} B",
                cert.subject,
                cert.current_key,
                cert.projected_key.name(),
                cert.projected_signature.name(),
                cert.current_der_bytes,
                cert.projected_der_bytes
            );
        }
        for t in &p.thresholds {
            let state = match (t.current_exceeds, t.projected_exceeds) {
                (true, _) => "already exceeded".red(),
                (false, true) => "exceeded when projected".yellow(),
                (false, false) => "within limit".green(),
            };
            println!(
                "    {} ({} B, {}): {}",
                t.name, t.limit_bytes, t.reference, state
            );
        }
    }

    fn display_pqc_score(&self, score: u8, level: &PqcLevel) {
        let label = level.label();
        let score_str = format!("{}/100", score);
        let colored_score = match score {
            0..=24 => score_str.red().bold(),
            25..=49 => score_str.yellow().bold(),
            50..=74 => score_str.cyan().bold(),
            _ => score_str.green().bold(),
        };
        let colored_label = match level {
            PqcLevel::None => format!("[{}]", label).red(),
            PqcLevel::Partial => format!("[{}]", label).yellow(),
            PqcLevel::Hybrid => format!("[{}]", label).cyan(),
            PqcLevel::Full => format!("[{}]", label).green(),
        };
        println!("\n  Score: {} {}", colored_score, colored_label);
    }

    fn display_pqc_recommendations(&self, assessment: &PqcReadinessAssessment) {
        if !assessment.recommendations.is_empty() {
            println!("\n  Recommendations:");
            for rec in &assessment.recommendations {
                println!("    - {}", rec.yellow());
            }
        }
    }
}
