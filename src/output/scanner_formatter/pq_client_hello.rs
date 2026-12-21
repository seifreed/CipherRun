use super::super::ScannerFormatter;
use crate::protocols::pq_client_hello::{
    ClientHelloToleranceVerdict, PqClientHelloToleranceResult,
};
use colored::Colorize;

impl<'a> ScannerFormatter<'a> {
    pub fn display_client_hello_tolerance(&self, result: &PqClientHelloToleranceResult) {
        for line in client_hello_tolerance_lines(result) {
            println!("{line}");
        }
    }
}

/// Terminal lines for the large post-quantum ClientHello probe.
fn client_hello_tolerance_lines(result: &PqClientHelloToleranceResult) -> Vec<String> {
    let verdict = result.verdict.label();
    let verdict = match result.verdict {
        ClientHelloToleranceVerdict::Tolerant => verdict.green(),
        ClientHelloToleranceVerdict::Intolerant => verdict.red().bold(),
        ClientHelloToleranceVerdict::FragmentationIntolerant => verdict.yellow(),
        ClientHelloToleranceVerdict::Inconclusive => verdict.normal(),
    };
    let mut lines = vec![
        "\n  Large ClientHello (PQ key share) tolerance:".to_string(),
        format!("    Verdict:    {verdict}"),
    ];
    for probe in &result.probes {
        lines.push(format!(
            "    {:<34} {:>5} B, {} record(s): {}",
            probe.kind.label(),
            probe.client_hello_bytes,
            probe.records,
            probe.summary()
        ));
    }
    lines.push(format!("    {}", result.details));
    lines
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::pq_client_hello::{HelloProbeKind, HelloProbeOutcome, HelloProbeResult};

    fn result(verdict: ClientHelloToleranceVerdict) -> PqClientHelloToleranceResult {
        PqClientHelloToleranceResult {
            verdict,
            probes: vec![HelloProbeResult {
                kind: HelloProbeKind::LargeSingleRecord,
                outcome: HelloProbeOutcome::ServerHello,
                client_hello_bytes: 1800,
                records: 1,
                alert: None,
                selected_group: Some("X25519MLKEM768".to_string()),
                detail: None,
            }],
            details: "summary".to_string(),
        }
    }

    #[test]
    fn lines_show_verdict_probes_and_details() {
        colored::control::set_override(false);
        for verdict in [
            ClientHelloToleranceVerdict::Tolerant,
            ClientHelloToleranceVerdict::Intolerant,
            ClientHelloToleranceVerdict::FragmentationIntolerant,
            ClientHelloToleranceVerdict::Inconclusive,
        ] {
            let lines = client_hello_tolerance_lines(&result(verdict));
            assert!(lines[1].ends_with(verdict.label()), "{lines:?}");
            assert!(lines[2].contains("1800 B, 1 record(s): ServerHello (X25519MLKEM768)"));
            assert_eq!(lines[3], "    summary");
        }
        let mut assessment = crate::pqc::PqcReadinessScorer::assess(None, None, &[]);
        assessment.apply_client_hello_tolerance(result(ClientHelloToleranceVerdict::Tolerant));
        let args = crate::cli::Args::default();
        ScannerFormatter::new(&args).display_pqc_readiness_results(&assessment);
    }
}
