use super::super::ScannerFormatter;
use crate::certificates::delegated_credentials::{
    DelegatedCredentialReport, DelegatedCredentialStatus, scheme_label,
};
use colored::{ColoredString, Colorize};

impl<'a> ScannerFormatter<'a> {
    /// RFC 9345 delegated-credential verdict of the certificate phase.
    pub fn display_delegated_credential(&self, report: &DelegatedCredentialReport) {
        self.print_section("Delegated Credential (RFC 9345):", 50);
        println!("  Status: {}", status_text(report.status));
        println!("  Details: {}", report.details);
        if let Some(code) = &report.error_code {
            println!("  Reason: {code}");
        }
        if let Some(scheme) = report.credential_scheme {
            println!("  Credential key: {}", scheme_label(scheme));
        }
        if let Some(scheme) = report.signature_scheme {
            println!("  Signed with: {}", scheme_label(scheme));
        }
        if let Some(expires) = report.expires_at {
            println!("  Expires: {}", expires.to_rfc3339());
        }
        for issue in &report.issues {
            println!("  {} {issue}", "Issue:".red());
        }
    }
}

fn status_text(status: DelegatedCredentialStatus) -> ColoredString {
    let label = status.label();
    match status {
        DelegatedCredentialStatus::Verified => label.green(),
        DelegatedCredentialStatus::Invalid => label.red(),
        DelegatedCredentialStatus::Unverified | DelegatedCredentialStatus::Inconclusive => {
            label.yellow()
        }
        DelegatedCredentialStatus::NotOffered => label.normal(),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::Args;

    #[test]
    fn renders_every_status() {
        let args = Args::default();
        let formatter = ScannerFormatter::new(&args);
        let mut served = DelegatedCredentialReport::inconclusive("tls_error");
        served.credential_scheme = Some(0x0403);
        served.signature_scheme = Some(0x0403);
        served.expires_at = chrono::DateTime::from_timestamp(1_700_000_000, 0);
        served.issues = vec!["The delegated credential has expired".to_string()];
        for status in [
            DelegatedCredentialStatus::NotOffered,
            DelegatedCredentialStatus::Inconclusive,
            DelegatedCredentialStatus::Unverified,
            DelegatedCredentialStatus::Verified,
            DelegatedCredentialStatus::Invalid,
        ] {
            served.status = status;
            formatter.display_delegated_credential(&served);
            assert!(!status_text(status).to_string().is_empty());
        }
        formatter.display_delegated_credential(&DelegatedCredentialReport {
            error_code: None,
            ..DelegatedCredentialReport::inconclusive("x")
        });
    }
}
