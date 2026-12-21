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

fn colored_verdict(verdict: ClientHelloToleranceVerdict) -> colored::ColoredString {
    let label = verdict.label();
    match verdict {
        ClientHelloToleranceVerdict::Tolerant => label.green(),
        ClientHelloToleranceVerdict::Intolerant => label.red().bold(),
        ClientHelloToleranceVerdict::FragmentationIntolerant => label.yellow(),
        ClientHelloToleranceVerdict::Inconclusive => label.normal(),
    }
}

/// Terminal lines for the large post-quantum ClientHello probe: the probes of
/// one address, or one compact line per address of a merged result.
fn client_hello_tolerance_lines(result: &PqClientHelloToleranceResult) -> Vec<String> {
    let mut lines = vec![
        "\n  Large ClientHello (PQ key share) tolerance:".to_string(),
        format!("    Verdict:    {}", colored_verdict(result.verdict)),
    ];
    if let Some(address) = &result.address {
        lines.push(format!("    Address:    {address}"));
    }
    for probe in &result.probes {
        lines.push(format!(
            "    {:<34} {:>5} B, {} record(s): {}",
            probe.kind.label(),
            probe.client_hello_bytes,
            probe.records,
            probe.summary()
        ));
    }
    for entry in &result.addresses {
        let failure = entry
            .first_failure()
            .map(|failure| format!(" ({failure})"))
            .unwrap_or_default();
        lines.push(format!(
            "    {:<34} {}{failure}",
            entry.address_label(),
            colored_verdict(entry.verdict)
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
            address: None,
            addresses: Vec::new(),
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

    #[test]
    fn lines_show_the_address_and_one_compact_line_per_merged_address() {
        colored::control::set_override(false);
        let mut single = result(ClientHelloToleranceVerdict::Tolerant);
        single.address = Some("192.0.2.1:443".to_string());
        assert_eq!(
            client_hello_tolerance_lines(&single)[2],
            "    Address:    192.0.2.1:443"
        );

        let mut failing = result(ClientHelloToleranceVerdict::Intolerant);
        failing.address = Some("192.0.2.2:443".to_string());
        failing.probes[0].outcome = HelloProbeOutcome::ConnectionReset;
        failing.probes[0].selected_group = None;
        let merged = PqClientHelloToleranceResult::merge([&single, &failing]).expect("merged");
        let lines = client_hello_tolerance_lines(&merged);

        assert_eq!(lines[1], "    Verdict:    intolerant");
        assert_eq!(
            lines[2].split_whitespace().collect::<Vec<_>>(),
            ["192.0.2.1:443", "tolerant"]
        );
        assert!(lines[3].starts_with("    192.0.2.2:443"), "{lines:?}");
        assert!(
            lines[3].ends_with("intolerant (large PQ hello (one record): connection reset)"),
            "{lines:?}"
        );
        assert!(lines[4].starts_with(
            "    2 addresses probed (intolerant 192.0.2.2:443; tolerant 192.0.2.1:443)."
        ));
    }
}
