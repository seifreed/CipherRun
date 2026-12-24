use super::super::ScannerFormatter;
use crate::pqc::group_negotiation::GroupNegotiationResult;
use crate::pqc::server_group_preference::{ServerGroupPreference, ServerGroupPreferenceVerdict};
use crate::pqc::{MigrationRoadmap, MlDsaChainProjection, PqcLevel, PqcReadinessAssessment};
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

        if let Some(negotiation) = &assessment.negotiated_group {
            println!("{}", negotiated_group_line(negotiation));
        }

        if let Some(preference) = &assessment.server_group_preference {
            println!("{}", server_group_preference_line(preference));
        }

        self.display_pqc_recommendations(assessment);

        if let Some(roadmap) = &assessment.migration_roadmap {
            println!("{}", migration_roadmap_lines(roadmap));
        }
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

/// `Negotiated group (<profile>): <group>`, green when post-quantum.
fn negotiated_group_line(negotiation: &GroupNegotiationResult) -> String {
    let label = negotiation.label();
    let label = match negotiation.post_quantum {
        Some(true) => label.green(),
        Some(false) => label.red(),
        None => label.yellow(),
    };
    let mut text = format!(
        "\n  Negotiated group with {}:\n    {label}",
        negotiation.client_profile_description
    );
    for entry in &negotiation.addresses {
        text.push_str(&format!(
            "\n      {}: {}",
            entry.address_label(),
            entry.label()
        ));
    }
    text
}

/// `Server group preference (client lists a classical group first, ...)`
/// with the verdict, green
/// when the server insists on PQ, with the detail and per-address verdicts.
fn server_group_preference_line(preference: &ServerGroupPreference) -> String {
    let label = preference.verdict.label();
    let label = match preference.verdict {
        ServerGroupPreferenceVerdict::InsistsOnPq => label.green(),
        ServerGroupPreferenceVerdict::FollowsClient
        | ServerGroupPreferenceVerdict::ClassicalOnly => label.red(),
        ServerGroupPreferenceVerdict::NotApplicable
        | ServerGroupPreferenceVerdict::Inconclusive => label.yellow(),
    };
    let mut text = format!(
        "\n  Server group preference (client lists a classical group first, key share for it only):\n    {label}: {}",
        preference.detail
    );
    for entry in &preference.addresses {
        text.push_str(&format!(
            "\n      {}: {}",
            entry.address_label(),
            entry.verdict.label()
        ));
    }
    text
}

/// The migration roadmap as terminal lines: one entry per step with its
/// phase, priority, timeline and action.
fn migration_roadmap_lines(roadmap: &MigrationRoadmap) -> String {
    let mut lines = vec!["\n  PQC migration roadmap:".to_string()];
    for step in &roadmap.steps {
        lines.push(format!(
            "    Phase {} [{}] {} ({})",
            step.phase,
            step.severity.label(),
            step.title,
            step.timeline
        ));
        lines.push(format!("      {}", step.action));
    }
    lines.join("\n")
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_roadmap_lists_each_step_and_is_displayed() {
        colored::control::set_override(false);
        let results = crate::output::pqc_tables::tests::full_pqc_results();
        let assessment = results.pqc_readiness().unwrap();
        let roadmap = assessment.migration_roadmap.as_ref().unwrap();
        assert_eq!(
            migration_roadmap_lines(roadmap),
            "\n  PQC migration roadmap:\n    Phase 2 [HIGH] Deploy X25519MLKEM768 hybrid key exchange (0-6 months)\n      Configure X25519MLKEM768 as preferred key share"
        );
        let args = crate::cli::Args::default();
        ScannerFormatter::new(&args).display_pqc_readiness_results(assessment);
    }
    use crate::protocols::pq_client_hello::HelloProbeOutcome;

    #[test]
    fn negotiated_group_is_shown_after_the_probes() {
        colored::control::set_override(false);
        let negotiation = |group: Option<&str>, post_quantum| GroupNegotiationResult {
            client_profile: "openssl-3.5-default".to_string(),
            client_profile_description: "OpenSSL 3.5+ default client groups".to_string(),
            outcome: HelloProbeOutcome::ServerHello,
            negotiated_group: group.map(str::to_string),
            post_quantum,
            hello_retry: false,
            detail: None,
            ..Default::default()
        };
        let line = negotiated_group_line(&negotiation(Some("X25519MLKEM768"), Some(true)));
        assert_eq!(
            line,
            "\n  Negotiated group with OpenSSL 3.5+ default client groups:\n    X25519MLKEM768"
        );
        assert!(
            negotiated_group_line(&negotiation(Some("x25519"), Some(false))).ends_with("x25519")
        );
        assert!(negotiated_group_line(&negotiation(None, None)).ends_with("no ephemeral group"));
        let merged = GroupNegotiationResult::merge(&[
            GroupNegotiationResult {
                address: Some("192.0.2.1:443".to_string()),
                ..negotiation(Some("x25519"), Some(false))
            },
            GroupNegotiationResult {
                address: Some("192.0.2.2:443".to_string()),
                ..negotiation(Some("X25519MLKEM768"), Some(true))
            },
        ])
        .unwrap();
        assert!(negotiated_group_line(&merged).ends_with(
            "x25519 (1 of 2 addresses)\n      192.0.2.1:443: x25519\n      192.0.2.2:443: X25519MLKEM768"
        ));

        let mut assessment: PqcReadinessAssessment = serde_json::from_value(serde_json::json!({
            "score": 80, "level": PqcLevel::Full, "pq_safe_groups": ["X25519MLKEM768"],
            "quantum_vulnerable_only": false, "hndl_risk": false, "recommendations": [],
        }))
        .expect("assessment JSON must deserialize");
        assessment.negotiated_group = Some(negotiation(Some("X25519MLKEM768"), Some(true)));
        assessment.apply_server_group_preference(
            negotiation(Some("x25519"), Some(false)),
            &crate::pqc::group_negotiation::CLASSICAL_FIRST,
            None,
        );
        let args = crate::cli::Args::default();
        ScannerFormatter::new(&args).display_pqc_readiness_results(&assessment);
    }

    #[test]
    fn server_group_preference_lists_verdict_detail_and_addresses() {
        colored::control::set_override(false);
        let probe = |address: &str, group: &str, post_quantum| GroupNegotiationResult {
            outcome: HelloProbeOutcome::ServerHello,
            negotiated_group: Some(group.to_string()),
            post_quantum: Some(post_quantum),
            address: Some(address.to_string()),
            ..Default::default()
        };
        let insists =
            ServerGroupPreference::classify(probe("192.0.2.1:443", "X25519MLKEM768", true), None);
        assert_eq!(
            server_group_preference_line(&insists),
            "\n  Server group preference (client lists a classical group first, key share for it only):\n    Server insists on PQ: the server chose X25519MLKEM768 although the client listed x25519 first and sent a key share for x25519 only"
        );
        let follows =
            ServerGroupPreference::classify(probe("192.0.2.2:443", "x25519", false), Some(true));
        let classical =
            ServerGroupPreference::classify(probe("192.0.2.3:443", "x25519", false), Some(false));
        let unknown =
            ServerGroupPreference::classify(probe("192.0.2.4:443", "x25519", false), None);
        assert!(
            server_group_preference_line(&unknown).contains("    Inconclusive: "),
            "{}",
            server_group_preference_line(&unknown)
        );
        let merged = ServerGroupPreference::merge(&[insists, follows, classical, unknown]).unwrap();
        let line = server_group_preference_line(&merged);
        assert!(
            line.contains("    Classical only: 4 addresses probed"),
            "{line}"
        );
        assert!(line.ends_with("\n      192.0.2.1:443: Server insists on PQ\n      192.0.2.2:443: Follows the client\n      192.0.2.3:443: Classical only\n      192.0.2.4:443: Inconclusive"), "{line}");
    }
}
