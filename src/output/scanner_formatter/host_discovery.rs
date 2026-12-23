use super::super::ScannerFormatter;
use crate::pqc::host_discovery::{
    DiscoverySource, HostDiscoveryReport, SiblingPqcStatus, SourceOutcome,
};
use colored::Colorize;

impl<'a> ScannerFormatter<'a> {
    pub fn display_host_discovery(&self, report: &HostDiscoveryReport) {
        self.print_section("Sibling Hosts (post-quantum check):", 50);
        println!(
            "  Domain: {}  (port {}, limit {})",
            report.domain, report.port, report.limit
        );

        let sources: Vec<String> = report
            .sources
            .iter()
            .map(|source| {
                let summary = match source.outcome {
                    SourceOutcome::Ok => {
                        format!("{} {}", source.source.label(), source.names_found)
                    }
                    SourceOutcome::Unavailable => format!("{} unavailable", source.source.label()),
                };
                match source.source {
                    DiscoverySource::CertificateTransparency if !report.ct_providers.is_empty() => {
                        format!("{summary} ({})", ct_provider_summary(report))
                    }
                    _ => summary,
                }
            })
            .collect();
        println!("  Sources: {}", sources.join(", "));
        println!(
            "  Candidates: {}  unresolved: {}  private/reserved skipped: {}{}",
            report.candidates,
            report.unresolved,
            report.blocked_private,
            if report.truncated {
                "  (truncated by limit)"
            } else {
                ""
            }
        );

        if report.hosts.is_empty() {
            println!("\n  No sibling host could be checked.");
            return;
        }

        let width = report
            .hosts
            .iter()
            .map(|host| host.hostname.len())
            .max()
            .unwrap_or(0)
            .max(4);
        println!(
            "\n  {:<width$}  {:<39}  {:<11}  Group",
            "Host", "IP", "PQC hybrid"
        );
        for host in &report.hosts {
            let label = format!("{:<11}", host.pqc.label());
            let status = match host.pqc {
                SiblingPqcStatus::Hybrid => label.green().bold(),
                SiblingPqcStatus::Classical => label.red(),
                SiblingPqcStatus::Unreachable
                | SiblingPqcStatus::Unknown
                | SiblingPqcStatus::Error => label.yellow(),
            };
            println!(
                "  {:<width$}  {:<39}  {}  {}",
                host.hostname,
                host.ip.to_string(),
                status,
                host.negotiated_group.as_deref().unwrap_or("-")
            );
            if let Some(error) = &host.error {
                println!("    error: {}", error.yellow());
            }
        }
    }
}

/// `ct_crtsh ok, ct_certspotter unavailable`.
fn ct_provider_summary(report: &HostDiscoveryReport) -> String {
    report
        .ct_providers
        .iter()
        .map(|provider| {
            let outcome = match provider.outcome {
                SourceOutcome::Ok => "ok",
                SourceOutcome::Unavailable => "unavailable",
            };
            format!("{} {outcome}", provider.provider.label())
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use crate::Args;
    use crate::output::ScannerFormatter;
    use crate::pqc::host_discovery::*;

    fn report(hosts: Vec<SiblingHost>) -> HostDiscoveryReport {
        HostDiscoveryReport {
            domain: "example.com".to_string(),
            limit: 25,
            port: 443,
            candidates: 4,
            unresolved: 1,
            blocked_private: 1,
            truncated: true,
            sources: vec![
                DiscoverySourceReport {
                    source: DiscoverySource::CertificateTransparency,
                    outcome: SourceOutcome::Unavailable,
                    names_found: 0,
                    error_code: Some("http_error".to_string()),
                },
                DiscoverySourceReport {
                    source: DiscoverySource::CertificateSan,
                    outcome: SourceOutcome::Ok,
                    names_found: 2,
                    error_code: None,
                },
            ],
            ct_providers: vec![
                CtProviderReport {
                    provider: CtProvider::CrtSh,
                    outcome: SourceOutcome::Unavailable,
                    names_found: 0,
                    error_code: Some("http_error".to_string()),
                },
                CtProviderReport {
                    provider: CtProvider::CertSpotter,
                    outcome: SourceOutcome::Ok,
                    names_found: 0,
                    error_code: None,
                },
            ],
            hosts,
        }
    }

    fn host(name: &str, pqc: SiblingPqcStatus, group: Option<&str>) -> SiblingHost {
        SiblingHost {
            hostname: name.to_string(),
            ip: "8.8.8.8".parse().unwrap(),
            sources: vec![DiscoverySource::CertificateSan],
            pqc,
            negotiated_group: group.map(str::to_string),
            error: None,
        }
    }

    #[test]
    fn renders_every_status_and_the_empty_case() {
        let args = Args::default();
        let formatter = ScannerFormatter::new(&args);
        formatter.display_host_discovery(&report(vec![
            host(
                "pq.example.com",
                SiblingPqcStatus::Hybrid,
                Some("X25519MLKEM768"),
            ),
            host(
                "api.example.com",
                SiblingPqcStatus::Classical,
                Some("x25519"),
            ),
            host("down.example.com", SiblingPqcStatus::Unreachable, None),
            host("old.example.com", SiblingPqcStatus::Unknown, None),
            SiblingHost {
                error: Some("Invalid target hostname".to_string()),
                ..host("bad.example.com", SiblingPqcStatus::Error, None)
            },
        ]));
        let mut empty = report(Vec::new());
        empty.truncated = false;
        empty.ct_providers.clear();
        formatter.display_host_discovery(&empty);
    }

    #[test]
    fn ct_provider_summary_lists_each_service() {
        assert_eq!(
            super::ct_provider_summary(&report(Vec::new())),
            "ct_crtsh unavailable, ct_certspotter ok"
        );
    }
}
