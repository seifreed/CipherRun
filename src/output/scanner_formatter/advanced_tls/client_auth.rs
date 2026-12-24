use super::super::{ClientCAsResult, ScannerFormatter, truncate_with_ellipsis};
use colored::Colorize;
impl<'a> ScannerFormatter<'a> {
    pub fn display_client_cas_results(&self, results: &ClientCAsResult) {
        self.print_section("Client Certificate CAs:", 50);

        match results.client_auth_required() {
            Some(true) => {}
            Some(false) => {
                println!(
                    "  {}",
                    "Client authentication: none (no client certificate requested)".yellow()
                );
                return;
            }
            None => {
                println!(
                    "  {} Client authentication inconclusive (no probe completed)",
                    "?".yellow().bold()
                );
                return;
            }
        }

        println!("  {}", client_auth_request_line(results));
        println!("  Acceptable CAs: {}", results.cas.len());

        if results.cas.is_empty() {
            println!("\n  {}", "No CA restrictions (any CA accepted)".cyan());
            return;
        }

        println!();
        for (i, ca) in results.cas.iter().enumerate() {
            self.display_single_client_ca(i, ca);
        }
    }

    fn display_single_client_ca(&self, index: usize, ca: &crate::protocols::client_cas::ClientCA) {
        println!("  {}. Client CA:", index + 1);

        if let Some(cn) = &ca.common_name {
            println!("     CN:  {}", cn.green());
        }

        if let Some(org) = &ca.organization {
            println!("     Org: {}", org.cyan());
        }

        let dn_preview = truncate_with_ellipsis(&ca.distinguished_name, self.expand_width(60));
        println!("     DN:  {}", dn_preview.dimmed());
    }
}

/// How the server answers a client without a certificate (testssl.sh's
/// `clientAuth`): it refuses it, accepts it, or that is unknown.
fn client_auth_request_line(results: &ClientCAsResult) -> String {
    use crate::protocols::client_cas::ClientAuthMode;
    match results.client_auth {
        Some(ClientAuthMode::Required) => format!(
            "{} Client authentication: required (handshakes without a client certificate are refused)",
            "!".red().bold()
        ),
        Some(ClientAuthMode::Optional) => format!(
            "{} Client authentication: optional (a client certificate is requested, not required)",
            "Y".green()
        ),
        _ => format!(
            "{} Client authentication: requested (whether a client certificate is required is unknown)",
            "?".yellow()
        ),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{ClientCAsResult, ScannerFormatter};
    use crate::cli::Args;

    fn result(requires_client_auth: bool, inconclusive: bool) -> ClientCAsResult {
        ClientCAsResult {
            cas: Vec::new(),
            requires_client_auth,
            inconclusive,
            client_auth: None,
        }
    }

    #[test]
    fn inconclusive_probe_is_not_reported_as_no_client_auth() {
        colored::control::set_override(false);
        assert_eq!(result(false, true).client_auth_required(), None);
        assert_eq!(result(false, false).client_auth_required(), Some(false));
        assert_eq!(result(true, false).client_auth_required(), Some(true));

        let args = Args::default();
        ScannerFormatter::new(&args).display_client_cas_results(&result(false, true));
    }

    #[test]
    fn request_line_names_the_client_auth_mode() {
        use crate::protocols::client_cas::ClientAuthMode;
        colored::control::set_override(false);
        let with = |mode| ClientCAsResult {
            client_auth: mode,
            ..result(true, false)
        };
        let line = |mode| super::client_auth_request_line(&with(mode));
        assert!(line(Some(ClientAuthMode::Required)).contains("required (handshakes"));
        assert!(line(Some(ClientAuthMode::Optional)).contains("optional"));
        assert!(line(None).contains("is unknown"));
    }
}
