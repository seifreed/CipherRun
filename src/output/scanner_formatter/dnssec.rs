use super::super::ScannerFormatter;
use crate::pqc::dnssec::{DnssecAssessment, DnssecStatus, DnssecValidation};
use colored::Colorize;

impl<'a> ScannerFormatter<'a> {
    pub fn display_dnssec_results(&self, assessment: &DnssecAssessment) {
        for line in dnssec_lines(assessment) {
            println!("{line}");
        }
    }
}

/// Terminal lines for the DNSSEC part of the PQC readiness section.
fn dnssec_lines(assessment: &DnssecAssessment) -> Vec<String> {
    let status = assessment.status.label();
    let status = match assessment.status {
        DnssecStatus::Signed => status.green(),
        DnssecStatus::Unsigned | DnssecStatus::DsWithoutDnskey => status.red(),
        DnssecStatus::DnskeyWithoutDs => status.yellow(),
        DnssecStatus::Inconclusive | DnssecStatus::NotApplicable => status.normal(),
    };
    let zone = assessment
        .zone
        .as_deref()
        .map(|zone| format!(" (zone {zone})"))
        .unwrap_or_default();
    let mut lines = vec![
        "\n  DNSSEC:".to_string(),
        format!("    Status:     {status}{zone}"),
    ];
    if assessment.validation != DnssecValidation::NotPerformed {
        lines.push(format!("    Validation: {}", assessment.validation.label()));
    }
    for alg in &assessment.algorithms {
        let quantum = match alg.quantum_vulnerable {
            Some(true) => "quantum-vulnerable".red().to_string(),
            _ => "quantum status unknown".to_string(),
        };
        lines.push(format!(
            "    Algorithm:  {} ({}) - {quantum}",
            alg.number, alg.name
        ));
    }
    for key in &assessment.dnskeys {
        let size = key
            .key_size_bits
            .map(|bits| format!(", {bits} bits"))
            .unwrap_or_default();
        let tag = key
            .key_tag
            .map(|tag| format!(" tag {tag}"))
            .unwrap_or_default();
        lines.push(format!(
            "    DNSKEY:     {}{tag}, algorithm {}{size}",
            key.role.to_uppercase(),
            key.algorithm
        ));
    }
    for ds in &assessment.ds_records {
        lines.push(format!(
            "    DS:         tag {}, algorithm {}, digest {}",
            ds.key_tag, ds.algorithm, ds.digest_name
        ));
    }
    for finding in &assessment.findings {
        lines.push(format!("    - {}", finding.yellow()));
    }
    lines
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqc::dnssec::{DnskeyInfo, DsRecordInfo, classify_algorithm};

    fn assessment(status: DnssecStatus) -> DnssecAssessment {
        DnssecAssessment {
            hostname: "www.example.com".to_string(),
            zone: Some("example.com".to_string()),
            status,
            validation: DnssecValidation::Secure,
            ds_records: vec![DsRecordInfo {
                key_tag: 2371,
                algorithm: 13,
                digest_type: 2,
                digest_name: "SHA-256".to_string(),
            }],
            dnskeys: vec![
                DnskeyInfo {
                    key_tag: Some(2371),
                    flags: 257,
                    role: "ksk".to_string(),
                    algorithm: 13,
                    key_size_bits: Some(256),
                },
                DnskeyInfo {
                    key_tag: None,
                    flags: 256,
                    role: "zsk".to_string(),
                    algorithm: 253,
                    key_size_bits: None,
                },
            ],
            algorithms: vec![classify_algorithm(13), classify_algorithm(253)],
            quantum_vulnerable: Some(true),
            legacy_sha1: false,
            findings: vec!["quantum finding".to_string()],
            error: None,
        }
    }

    #[test]
    fn signed_zone_lines_list_algorithms_keys_ds_and_findings() {
        colored::control::set_override(false);
        let lines = dnssec_lines(&assessment(DnssecStatus::Signed));
        let text = lines.join("\n");
        assert!(text.contains("Status:     "));
        assert!(text.contains("signed"));
        assert!(text.contains("(zone example.com)"));
        assert!(text.contains("Validation: secure"));
        assert!(text.contains("Algorithm:  13 (ECDSAP256SHA256) - "));
        assert!(text.contains("quantum-vulnerable"));
        assert!(text.contains("Algorithm:  253 (ALG253) - quantum status unknown"));
        assert!(text.contains("DNSKEY:     KSK tag 2371, algorithm 13, 256 bits"));
        assert!(text.contains("DNSKEY:     ZSK, algorithm 253"));
        assert!(text.contains("DS:         tag 2371, algorithm 13, digest SHA-256"));
        assert!(text.contains("quantum finding"));
        let args = crate::cli::Args::default();
        let readiness = crate::pqc::PqcReadinessAssessment {
            score: 0,
            level: crate::pqc::PqcLevel::None,
            pq_safe_groups: Vec::new(),
            quantum_vulnerable_only: true,
            hndl_risk: false,
            recommendations: Vec::new(),
            dnssec: Some(assessment(DnssecStatus::Signed)),
            chain_size_projection: None,
            client_hello_tolerance: None,
            negotiated_group: None,
            server_group_preference: None,
            migration_roadmap: None,
        };
        ScannerFormatter::new(&args).display_pqc_readiness_results(&readiness);
    }

    #[test]
    fn every_status_renders_and_unvalidated_zones_omit_validation() {
        for status in [
            DnssecStatus::Unsigned,
            DnssecStatus::DsWithoutDnskey,
            DnssecStatus::DnskeyWithoutDs,
            DnssecStatus::Inconclusive,
            DnssecStatus::NotApplicable,
        ] {
            let mut value = assessment(status);
            value.validation = DnssecValidation::NotPerformed;
            value.zone = None;
            let text = dnssec_lines(&value).join("\n");
            assert!(text.contains(status.label()));
            assert!(!text.contains("Validation:"));
            assert!(!text.contains("(zone"));
        }
    }
}
