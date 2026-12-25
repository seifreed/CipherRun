#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StarttlsInjectionStatus {
    Vulnerable,
    NotVulnerable,
    Inconclusive,
    /// The server turned the session away (a refused greeting or STARTTLS
    /// command): nothing was upgraded, so nothing can be injected, unless a
    /// backend that took sessions of this scan is throttling it (see
    /// `StarttlsInjectionTester::probe_session`).
    SessionRefused,
    /// No greeting or reply came in time before the STARTTLS go-ahead (or
    /// the server closed): the session was turned away before the
    /// ClientHello. Throttling on a backend that took sessions of this scan
    /// (as in `negotiate_starttls_paced`), otherwise no answer.
    SessionUnanswered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StarttlsInjectionProtocol {
    Smtp,
    Imap,
    Pop3,
}

impl StarttlsInjectionProtocol {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Smtp => "SMTP",
            Self::Imap => "IMAP",
            Self::Pop3 => "POP3",
        }
    }
}

#[derive(Debug, Clone)]
pub struct StarttlsInjectionResult {
    pub vulnerable: bool,
    pub smtp_vulnerable: bool,
    pub imap_vulnerable: bool,
    pub pop3_vulnerable: bool,
    pub inconclusive: bool,
    pub details: Vec<String>,
}

pub(super) fn empty_result() -> StarttlsInjectionResult {
    StarttlsInjectionResult {
        vulnerable: false,
        smtp_vulnerable: false,
        imap_vulnerable: false,
        pop3_vulnerable: false,
        inconclusive: false,
        details: Vec::new(),
    }
}

pub(super) fn record_probe_status(
    result: &mut StarttlsInjectionResult,
    protocol: StarttlsInjectionProtocol,
    status: StarttlsInjectionStatus,
) {
    let protocol_name = protocol.name();
    match status {
        StarttlsInjectionStatus::Vulnerable => {
            result.vulnerable = true;
            mark_protocol_vulnerable(result, protocol);
            result.details.push(format!(
                "{} STARTTLS injection detected - commands can be injected before TLS upgrade",
                protocol_name
            ));
        }
        StarttlsInjectionStatus::NotVulnerable | StarttlsInjectionStatus::SessionRefused => {
            result
                .details
                .push(format!("{} STARTTLS injection not detected", protocol_name));
        }
        StarttlsInjectionStatus::Inconclusive | StarttlsInjectionStatus::SessionUnanswered => {
            result.inconclusive = true;
            result.details.push(format!(
                "{} STARTTLS injection test inconclusive - unable to complete probe",
                protocol_name
            ));
        }
    }
}

pub(super) fn record_probe_error(
    result: &mut StarttlsInjectionResult,
    protocol: StarttlsInjectionProtocol,
    error: &dyn std::fmt::Display,
) {
    result.inconclusive = true;
    result
        .details
        .push(format!("{} test error: {}", protocol.name(), error));
}

pub(super) fn record_nonstandard_port(result: &mut StarttlsInjectionResult, port: u16) {
    result.details.push(format!(
        "Port {} is not a standard STARTTLS port (25, 143, 110, 587)",
        port
    ));
}

fn mark_protocol_vulnerable(
    result: &mut StarttlsInjectionResult,
    protocol: StarttlsInjectionProtocol,
) {
    match protocol {
        StarttlsInjectionProtocol::Smtp => result.smtp_vulnerable = true,
        StarttlsInjectionProtocol::Imap => result.imap_vulnerable = true,
        StarttlsInjectionProtocol::Pop3 => result.pop3_vulnerable = true,
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vulnerable_smtp_marks_overall_and_protocol_flags() {
        let mut result = empty_result();

        record_probe_status(
            &mut result,
            StarttlsInjectionProtocol::Smtp,
            StarttlsInjectionStatus::Vulnerable,
        );

        assert!(result.vulnerable);
        assert!(result.smtp_vulnerable);
        assert!(!result.imap_vulnerable);
    }

    #[test]
    fn inconclusive_probe_marks_inconclusive() {
        let mut result = empty_result();

        record_probe_status(
            &mut result,
            StarttlsInjectionProtocol::Imap,
            StarttlsInjectionStatus::Inconclusive,
        );

        assert!(result.inconclusive);
        assert!(result.details[0].contains("IMAP"));
    }

    #[test]
    fn nonstandard_port_adds_detail_only() {
        let mut result = empty_result();

        record_nonstandard_port(&mut result, 9999);

        assert!(!result.vulnerable);
        assert!(result.details[0].contains("not a standard STARTTLS port"));
    }

    #[test]
    fn every_protocol_records_vulnerable_and_not_vulnerable_outcomes() {
        let cases = [
            (StarttlsInjectionProtocol::Smtp, "SMTP"),
            (StarttlsInjectionProtocol::Imap, "IMAP"),
            (StarttlsInjectionProtocol::Pop3, "POP3"),
        ];

        for (protocol, name) in cases {
            assert_eq!(protocol.name(), name);

            let mut vulnerable = empty_result();
            record_probe_status(
                &mut vulnerable,
                protocol,
                StarttlsInjectionStatus::Vulnerable,
            );
            assert!(vulnerable.vulnerable);
            assert!(vulnerable.details[0].contains(name));
            assert_eq!(
                [
                    vulnerable.smtp_vulnerable,
                    vulnerable.imap_vulnerable,
                    vulnerable.pop3_vulnerable,
                ],
                [
                    protocol == StarttlsInjectionProtocol::Smtp,
                    protocol == StarttlsInjectionProtocol::Imap,
                    protocol == StarttlsInjectionProtocol::Pop3,
                ]
            );

            let mut safe = empty_result();
            record_probe_status(&mut safe, protocol, StarttlsInjectionStatus::NotVulnerable);
            assert!(!safe.vulnerable);
            assert!(!safe.inconclusive);
            assert!(safe.details[0].contains(name));
        }
    }

    #[test]
    fn probe_errors_are_reported_as_inconclusive() {
        let mut result = empty_result();

        record_probe_error(
            &mut result,
            StarttlsInjectionProtocol::Pop3,
            &"connection refused",
        );

        assert!(result.inconclusive);
        assert!(result.details[0].contains("POP3 test error: connection refused"));
    }
}
