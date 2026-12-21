use super::{ProtocolTestResult, ScannerFormatter, format_timing};
use colored::{ColoredString, Colorize};
impl<'a> ScannerFormatter<'a> {
    /// Display protocol test results
    pub fn display_protocol_results(&self, results: &[ProtocolTestResult]) {
        println!("\n{}", self.section_header("Protocol Support:"));
        println!("{}", "-".repeat(self.expand_width(50)));

        for result in results {
            self.display_single_protocol_result(result);
        }

        self.display_protocol_features(results);
    }

    /// Display a single protocol test result
    fn display_single_protocol_result(&self, result: &ProtocolTestResult) {
        let deprecated_protocol = result.protocol.is_deprecated();
        let (check_colored, status) =
            protocol_status_parts(deprecated_protocol, result.supported, result.inconclusive);

        let deprecated = if deprecated_protocol {
            " (DEPRECATED)".red()
        } else {
            "".normal()
        };

        let timing = format_timing(self.args.output.show_times, result.handshake_time_ms);
        println!(
            "  {:<15} {} {}{}{}",
            result.protocol, check_colored, status, deprecated, timing
        );
    }

    /// Display protocol features (heartbeat extension). Protocols without TLS
    /// extensions (SSLv2, QUIC) get no row: the feature does not apply there.
    fn display_protocol_features(&self, results: &[ProtocolTestResult]) {
        let feature_rows: Vec<&ProtocolTestResult> = feature_rows(results).collect();

        if !feature_rows.is_empty() {
            println!("\n{}", self.section_header("Protocol Features:"));
            println!("{}", "-".repeat(self.expand_width(50)));

            for result in feature_rows {
                let heartbeat_status = match result.heartbeat_enabled {
                    Some(true) => "Yes".yellow(),
                    Some(false) => "No".normal(),
                    None => "Inconclusive".yellow(),
                };
                println!(
                    "  {:<15} Heartbeat Extension: {}",
                    result.protocol, heartbeat_status
                );
            }
        }
    }
}

/// Supported protocols for which per-protocol TLS extension features apply.
fn feature_rows(results: &[ProtocolTestResult]) -> impl Iterator<Item = &ProtocolTestResult> {
    results
        .iter()
        .filter(|r| r.supported && r.protocol.has_tls_extension_features())
}

/// Indicator and status for one protocol row, coloured by what the result
/// means for security: offering a deprecated protocol (SSLv2/SSLv3/TLS 1.0/
/// TLS 1.1) is bad and shown red, refusing it is good and shown green; for
/// current protocols support is green and its absence red.
fn protocol_status_parts(
    deprecated_protocol: bool,
    supported: bool,
    inconclusive: bool,
) -> (ColoredString, ColoredString) {
    if inconclusive {
        return ("?".yellow(), "Inconclusive".yellow());
    }
    let good = supported != deprecated_protocol;
    let (indicator, status) = if supported {
        ("Y", "Supported")
    } else {
        ("X", "Not supported")
    };
    if good {
        (indicator.green(), status.green())
    } else {
        (indicator.red(), status.red())
    }
}

#[cfg(test)]
mod protocol_status_tests {
    use super::{feature_rows, protocol_status_parts};
    use crate::protocols::{Protocol, ProtocolTestResult};

    fn supported(protocol: Protocol) -> ProtocolTestResult {
        ProtocolTestResult {
            protocol,
            supported: true,
            inconclusive: false,
            preferred: false,
            ciphers_count: 0,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        }
    }

    #[test]
    fn heartbeat_rows_skip_quic_and_sslv2() {
        let mut unsupported = supported(Protocol::TLS11);
        unsupported.supported = false;
        let results = [
            supported(Protocol::SSLv2),
            unsupported,
            supported(Protocol::TLS12),
            supported(Protocol::TLS13),
            supported(Protocol::QUIC),
        ];
        let rows: Vec<Protocol> = feature_rows(&results).map(|r| r.protocol).collect();
        assert_eq!(rows, vec![Protocol::TLS12, Protocol::TLS13]);
    }
    use colored::Color;

    #[test]
    fn deprecated_protocols_are_red_when_offered_and_green_when_refused() {
        let (indicator, status) = protocol_status_parts(true, true, false);
        assert_eq!(indicator.fgcolor, Some(Color::Red));
        assert_eq!(status.fgcolor, Some(Color::Red));
        assert_eq!(&*status, "Supported");
        let (indicator, status) = protocol_status_parts(true, false, false);
        assert_eq!(indicator.fgcolor, Some(Color::Green));
        assert_eq!(&*status, "Not supported");
        assert_eq!(status.fgcolor, Some(Color::Green));
    }

    #[test]
    fn current_protocols_are_green_when_offered_and_red_when_missing() {
        let (indicator, status) = protocol_status_parts(false, true, false);
        assert_eq!(&*indicator, "Y");
        assert_eq!(status.fgcolor, Some(Color::Green));
        let (indicator, status) = protocol_status_parts(false, false, false);
        assert_eq!(&*indicator, "X");
        assert_eq!(status.fgcolor, Some(Color::Red));
        let (indicator, status) = protocol_status_parts(true, false, true);
        assert_eq!(&*indicator, "?");
        assert_eq!(status.fgcolor, Some(Color::Yellow));
    }
}
