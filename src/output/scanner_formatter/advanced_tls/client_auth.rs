use super::super::{ClientCAsResult, ScannerFormatter, truncate_with_ellipsis};
use colored::Colorize;
impl<'a> ScannerFormatter<'a> {
    pub fn display_client_cas_results(&self, results: &ClientCAsResult) {
        self.print_section("Client Certificate CAs:", 50);

        match client_auth_required(results) {
            Some(true) => {}
            Some(false) => {
                println!(
                    "  {}",
                    "Server does not require client authentication".yellow()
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

        println!(
            "  {} Server requires client certificate authentication",
            "Y".green()
        );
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

/// Whether the server asks for a client certificate: `None` when no probe
/// completed, which must not read as "not required".
fn client_auth_required(results: &ClientCAsResult) -> Option<bool> {
    if results.requires_client_auth {
        Some(true)
    } else if results.inconclusive {
        None
    } else {
        Some(false)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{ClientCAsResult, ScannerFormatter, client_auth_required};
    use crate::cli::Args;

    fn result(requires_client_auth: bool, inconclusive: bool) -> ClientCAsResult {
        ClientCAsResult {
            cas: Vec::new(),
            requires_client_auth,
            inconclusive,
        }
    }

    #[test]
    fn inconclusive_probe_is_not_reported_as_no_client_auth() {
        colored::control::set_override(false);
        assert_eq!(client_auth_required(&result(false, true)), None);
        assert_eq!(client_auth_required(&result(false, false)), Some(false));
        assert_eq!(client_auth_required(&result(true, false)), Some(true));

        let args = Args::default();
        ScannerFormatter::new(&args).display_client_cas_results(&result(false, true));
    }
}
