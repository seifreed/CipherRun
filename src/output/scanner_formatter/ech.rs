use super::super::ScannerFormatter;
use crate::protocols::ech::{EchReport, EchStatus};
use colored::{ColoredString, Colorize};

impl<'a> ScannerFormatter<'a> {
    /// Encrypted ClientHello verdict of an `--ech` scan.
    pub fn display_ech(&self, report: &EchReport) {
        self.print_section("Encrypted ClientHello (ECH):", 50);
        println!("  Status: {}", status_text(report.status));
        if let Some(code) = &report.error_code {
            println!("  Reason: {code}");
        }
        if report.published_configs.is_empty() {
            println!("  Published configs: none in the HTTPS record");
        } else {
            println!("  Published configs:");
            for config in &report.published_configs {
                println!("    {}", config.summary());
            }
        }
        match &report.retry_configs {
            Some(configs) => {
                println!("  Retry configs sent by the server:");
                for config in configs {
                    println!("    {}", config.summary());
                }
            }
            None if report.status == EchStatus::Rejected => {
                println!("  Retry configs sent by the server: none");
            }
            None => {}
        }
    }
}

fn status_text(status: EchStatus) -> ColoredString {
    let label = status.label();
    match status {
        EchStatus::Accepted => label.green(),
        EchStatus::Rejected => label.red(),
        EchStatus::AcceptedAfterRetry | EchStatus::NotPublished | EchStatus::Inconclusive => {
            label.yellow()
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::Args;
    use crate::protocols::ech::parse_config_list;

    #[test]
    fn renders_every_status() {
        let args = Args::default();
        let formatter = ScannerFormatter::new(&args);
        let configs = parse_config_list(&crate::protocols::ech::config_list_fixture(
            1,
            "public.example",
        ))
        .unwrap();
        for status in [
            EchStatus::Accepted,
            EchStatus::AcceptedAfterRetry,
            EchStatus::Rejected,
            EchStatus::NotPublished,
        ] {
            formatter.display_ech(&EchReport::new(status, configs.clone()));
            assert!(!status_text(status).to_string().is_empty());
        }
        let mut retried = EchReport::new(EchStatus::AcceptedAfterRetry, configs.clone());
        retried.retry_configs = Some(configs);
        formatter.display_ech(&retried);
        formatter.display_ech(&EchReport::inconclusive(Vec::new(), "connect_failed"));
        assert!(!status_text(EchStatus::Inconclusive).to_string().is_empty());
    }
}
