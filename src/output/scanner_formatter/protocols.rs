use super::{ProtocolTestResult, ScannerFormatter, format_timing};
use crate::protocols::Protocol;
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

    /// Display the per-protocol features the JSON/XML/HTML protocol rows
    /// carry: heartbeat extension, secure renegotiation and session
    /// resumption. Protocols without TLS extensions (SSLv2, QUIC) get no row:
    /// the features do not apply there.
    fn display_protocol_features(&self, results: &[ProtocolTestResult]) {
        let feature_rows: Vec<&ProtocolTestResult> = feature_rows(results).collect();

        if !feature_rows.is_empty() {
            println!("\n{}", self.section_header("Protocol Features:"));
            println!("{}", "-".repeat(self.expand_width(50)));

            for result in feature_rows {
                println!("  {}", result.protocol);
                for (label, status) in protocol_feature_lines(result) {
                    println!("    {label:<22} {status}");
                }
            }
        }
    }
}

/// One `(label, status)` line per feature of a protocol row. `null` reads
/// "Not measured"; a feature the protocol does not have (renegotiation and
/// session-ID resumption on TLS 1.3) reads "N/A", and the TLS 1.3 heartbeat,
/// which only the encrypted EncryptedExtensions carry, "Not visible".
/// The TLS 1.3 heartbeat row: the extension is answered in the encrypted
/// EncryptedExtensions (RFC 8446 §4.2), out of a ServerHello probe's sight.
pub(crate) const TLS13_HEARTBEAT_STATUS: &str = "Not visible (encrypted in TLS 1.3)";

pub(crate) fn protocol_feature_lines(
    result: &ProtocolTestResult,
) -> [(&'static str, ColoredString); 4] {
    let not_applicable = || "N/A (TLS 1.3)".normal();
    let heartbeat = match result.heartbeat_enabled {
        Some(true) => "Yes".yellow(),
        Some(false) => "No".normal(),
        None if result.protocol == Protocol::TLS13 => TLS13_HEARTBEAT_STATUS.normal(),
        None => "Inconclusive".yellow(),
    };
    let renegotiation = if result.protocol.has_renegotiation() {
        match result.secure_renegotiation {
            Some(true) => "Supported".green(),
            Some(false) => "Not supported".red(),
            None => "Not measured".yellow(),
        }
    } else {
        not_applicable()
    };
    let caching = if result.protocol == Protocol::TLS13 {
        not_applicable()
    } else {
        resumption_status(result.session_resumption_caching)
    };
    [
        ("Heartbeat Extension:", heartbeat),
        ("Secure Renegotiation:", renegotiation),
        ("Session ID Caching:", caching),
        (
            "Session Tickets:",
            resumption_status(result.session_resumption_tickets),
        ),
    ]
}

fn resumption_status(value: Option<bool>) -> ColoredString {
    match value {
        Some(true) => "Yes".normal(),
        Some(false) => "No".normal(),
        None => "Not measured".yellow(),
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
/// current protocols support is green and its absence red. Support wins over
/// `inconclusive`, as in [`ProtocolTestResult::status_label`] (the CSV,
/// HTML and XML status): a multi-IP protocol every scanned address accepts
/// stays supported when another address could not be scanned.
fn protocol_status_parts(
    deprecated_protocol: bool,
    supported: bool,
    inconclusive: bool,
) -> (ColoredString, ColoredString) {
    if inconclusive && !supported {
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
    use super::{feature_rows, protocol_feature_lines, protocol_status_parts};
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

    /// A multi-IP aggregate whose scanned addresses all accept TLS 1.2 while
    /// another address could not be scanned is `supported` and
    /// `inconclusive`: the terminal says "Supported", as the CSV, HTML and
    /// XML status (`ProtocolTestResult::status_label`) does.
    #[test]
    fn a_supported_protocol_with_an_unscanned_address_reads_supported() {
        let mut tls12 = supported(Protocol::TLS12);
        tls12.inconclusive = true;
        let (indicator, status) = protocol_status_parts(false, true, true);
        assert_eq!(&*indicator, "Y");
        assert_eq!(&*status, tls12.status_label());
        assert_eq!(status.fgcolor, Some(Color::Green));
    }

    fn lines(result: &ProtocolTestResult) -> Vec<(&'static str, String)> {
        protocol_feature_lines(result)
            .into_iter()
            .map(|(label, status)| (label, (*status).to_string()))
            .collect()
    }

    /// The session-resumption rows the other formats show per protocol are
    /// printed in the terminal too: yes, no, or not measured (`null`).
    #[test]
    fn feature_lines_show_per_protocol_resumption_and_renegotiation() {
        let mut tls12 = supported(Protocol::TLS12);
        tls12.heartbeat_enabled = Some(false);
        tls12.secure_renegotiation = Some(true);
        tls12.session_resumption_caching = Some(true);
        tls12.session_resumption_tickets = Some(false);
        assert_eq!(
            lines(&tls12),
            vec![
                ("Heartbeat Extension:", "No".to_string()),
                ("Secure Renegotiation:", "Supported".to_string()),
                ("Session ID Caching:", "Yes".to_string()),
                ("Session Tickets:", "No".to_string()),
            ]
        );

        let mut tls13 = supported(Protocol::TLS13);
        tls13.session_resumption_tickets = Some(true);
        assert_eq!(
            lines(&tls13),
            vec![
                (
                    "Heartbeat Extension:",
                    "Not visible (encrypted in TLS 1.3)".to_string()
                ),
                ("Secure Renegotiation:", "N/A (TLS 1.3)".to_string()),
                ("Session ID Caching:", "N/A (TLS 1.3)".to_string()),
                ("Session Tickets:", "Yes".to_string()),
            ]
        );

        let mut tls10 = supported(Protocol::TLS10);
        tls10.heartbeat_enabled = Some(true);
        tls10.secure_renegotiation = Some(false);
        assert_eq!(
            lines(&tls10),
            vec![
                ("Heartbeat Extension:", "Yes".to_string()),
                ("Secure Renegotiation:", "Not supported".to_string()),
                ("Session ID Caching:", "Not measured".to_string()),
                ("Session Tickets:", "Not measured".to_string()),
            ]
        );
        assert_eq!(
            lines(&supported(Protocol::TLS11))[1],
            ("Secure Renegotiation:", "Not measured".to_string())
        );
    }
}
