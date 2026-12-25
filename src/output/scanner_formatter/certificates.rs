use super::{
    CertificateAnalysisResult, CertificateChain, CertificateInfo, ColoredString, RevocationResult,
    ScannerFormatter, TrustValidationResult, ValidationResult, format_bool_indicator,
    format_key_size, format_revocation_status, format_status_indicator, get_cert_type,
    truncate_with_ellipsis,
};
use colored::Colorize;

/// Servers normally omit the root; a chain that validates to a stored root is
/// complete for clients, so only a chain that reaches no trusted root is
/// flagged.
fn chain_completeness(chain: &CertificateChain, validation: &ValidationResult) -> ColoredString {
    let aia_completed = validation.issues.iter().any(|issue| {
        issue.issue_type == crate::certificates::validator::IssueType::ChainIncomplete
    });
    if chain.is_complete() {
        "Y Yes".green()
    } else if aia_completed && validation.trust_chain_valid {
        "! No (missing intermediates downloaded through AIA)".yellow()
    } else if validation.trust_chain_valid {
        "Y Yes (root from trust store)".green()
    } else {
        "! No root CA".yellow()
    }
}

impl<'a> ScannerFormatter<'a> {
    /// Display certificate analysis results
    pub fn display_certificate_results(&self, result: &CertificateAnalysisResult) {
        self.display_titled_certificate_results("Certificate Analysis:", result);
    }

    /// Display a chain the server serves for another key type, like the
    /// main one, under its own title.
    pub fn display_additional_certificate_results(
        &self,
        chain: &crate::scanner::KeyTypeCertificateChain,
    ) {
        self.display_titled_certificate_results(
            &format!("Certificate Analysis ({}, also served):", chain.label()),
            &chain.analysis,
        );
    }

    fn display_titled_certificate_results(&self, title: &str, result: &CertificateAnalysisResult) {
        self.print_section(title, 50);

        if let Some(cert) = result.chain.leaf() {
            self.display_certificate_info(cert);
        }
        if let Some(sct_delivery) = &result.sct_delivery {
            println!("  SCT Sources:        {}", sct_delivery.sources_line());
            if let Some(logs) = sct_delivery.logs_line() {
                println!("  SCT Logs:           {logs}");
            }
        }

        self.display_chain_summary(&result.chain, &result.validation);
        let revoked = result.revocation.as_ref().is_some_and(|revocation| {
            revocation.status == crate::certificates::revocation::RevocationStatus::Revoked
        });
        self.display_validation_status(&result.validation, revoked);

        if let Some(revocation) = &result.revocation {
            self.display_revocation_status(revocation);
        }
    }

    /// Display certificate information (subject, issuer, validity, key details)
    fn display_certificate_info(&self, cert: &CertificateInfo) {
        println!("\n{}", self.section_header("Certificate Information:"));
        println!("  Subject:    {}", cert.subject);
        println!("  Issuer:     {}", cert.issuer);
        println!("  Valid From: {}", cert.not_before);
        println!("  Valid To:   {}", cert.not_after);

        if let Some(ref countdown) = cert.expiry_countdown {
            println!("  Expires:    {}", countdown.yellow());
        }

        println!("  Serial:     {}", cert.serial_number);
        self.display_certificate_key_info(cert);
        println!("  Signature:  {}", cert.signature_algorithm);
        println!(
            "  Certificate Authority: {}",
            if cert.is_ca { "Yes" } else { "No" }
        );
        self.display_certificate_fingerprints(cert);
        self.display_certificate_usage(cert);
        self.display_certificate_warnings(cert);
        self.display_certificate_sans(cert);
    }

    /// Display certificate key information
    fn display_certificate_key_info(&self, cert: &CertificateInfo) {
        for line in certificate_key_info_lines(cert) {
            println!("{}", line);
        }
    }

    /// Display certificate fingerprints and pins
    fn display_certificate_fingerprints(&self, cert: &CertificateInfo) {
        if let Some(ref fingerprint) = cert.fingerprint_sha256 {
            println!("  Fingerprint SHA256: {}", fingerprint);
        }
        if let Some(ref pin) = cert.pin_sha256 {
            println!("  Pin SHA256 (HPKP):  {}", pin);
        }
        if let Some(ref aia_url) = cert.aia_url {
            println!("  AIA URL:            {}", aia_url);
        }
        if let Some(ref ct) = cert.certificate_transparency {
            println!("  Cert Transparency:  {}", ct);
        }
    }

    /// Display certificate usage constraints
    fn display_certificate_usage(&self, cert: &CertificateInfo) {
        if !cert.key_usage.is_empty() {
            println!("  Key Usage:        {}", cert.key_usage.join(", "));
        }
        if !cert.extended_key_usage.is_empty() {
            println!(
                "  Extended Key Usage: {}",
                cert.extended_key_usage.join(", ")
            );
        }
        if !cert.ev_oids.is_empty() {
            println!("  EV OIDs:          {}", cert.ev_oids.join(", "));
        }
    }

    /// Display certificate warnings (e.g., Debian weak key)
    fn display_certificate_warnings(&self, cert: &CertificateInfo) {
        if self.warning_mode() != super::WarningMode::Default {
            return;
        }

        if let Some(true) = cert.debian_weak_key {
            println!(
                "  {}",
                "!! WARNING: Debian Weak Key Detected (CVE-2008-0166)"
                    .red()
                    .bold()
            );
        }
    }

    /// Display certificate SANs
    fn display_certificate_sans(&self, cert: &CertificateInfo) {
        if !cert.san.is_empty() {
            println!("\n  Subject Alternative Names:");
            for san in &cert.san {
                println!("    - {}", san);
            }
        }
    }

    /// Display certificate chain summary and optional full chain details
    fn display_chain_summary(&self, chain: &CertificateChain, validation: &ValidationResult) {
        println!("\n{}", self.section_header("Certificate Chain:"));
        println!("  Chain Length: {} certificates", chain.chain_length);
        println!("  Chain Size:   {} bytes", chain.chain_size_bytes);
        println!("  Complete:     {}", chain_completeness(chain, validation));

        if self.args.scan.show_certificates && chain.certificates.len() > 1 {
            self.display_full_certificate_chain(chain);
        }
    }

    /// Display full certificate chain details
    fn display_full_certificate_chain(&self, chain: &CertificateChain) {
        println!("\n  {}", self.section_header("Full Certificate Chain:"));
        let chain_len = chain.certificates.len();

        for (i, cert) in chain.certificates.iter().enumerate() {
            let cert_type = get_cert_type(i, chain_len);
            println!(
                "\n  {}. {} ({})",
                i + 1,
                cert_type.yellow(),
                cert.subject.green()
            );
            println!("     Issuer:     {}", cert.issuer);
            println!("     Valid From: {}", cert.not_before);
            println!("     Valid To:   {}", cert.not_after);
            for line in certificate_key_info_lines(cert) {
                println!("     {}", line.trim_start());
            }
            println!("     Signature:  {}", cert.signature_algorithm);
        }
    }

    /// Display certificate validation status and issues
    fn display_validation_status(&self, validation: &ValidationResult, revoked: bool) {
        println!("\n{}", self.section_header("Validation:"));
        let validation_status = if revoked {
            "X Revoked".red().bold()
        } else if validation.valid {
            "Y Valid".green().bold()
        } else {
            "X Invalid".red().bold()
        };
        println!("  Status:           {}", validation_status);
        println!(
            "  Hostname Match:   {}",
            format_bool_indicator(validation.hostname_match, "Yes", "No")
        );
        println!(
            "  Not Expired:      {}",
            format_bool_indicator(validation.not_expired, "Yes", "Expired")
        );
        println!(
            "  Trust Chain:      {}",
            format_bool_indicator(validation.trust_chain_valid, "Valid", "Invalid")
        );

        if let Some(trusted_ca) = &validation.trusted_ca {
            println!("  Trusted CA:       {} {}", "Y".green(), trusted_ca);
        }

        if let Some(ref platform_trust) = validation.platform_trust {
            self.display_platform_trust_breakdown(platform_trust);
        }

        self.display_validation_issues(validation);
    }

    /// Display validation issues
    fn display_validation_issues(&self, validation: &ValidationResult) {
        if !validation.issues.is_empty() {
            println!("\n{}", "  Issues:".yellow());
            for issue in &validation.issues {
                println!(
                    "    [{}] {}",
                    issue.severity.colored_display(),
                    issue.description
                );
            }
        }
    }

    /// Display revocation status (OCSP/CRL)
    fn display_revocation_status(&self, revocation: &RevocationResult) {
        println!("\n{}", self.section_header("Revocation Status:"));
        let status_str = format_revocation_status(&revocation.status);
        println!("  Status:        {}", status_str);
        println!("  Method:        {:?}", revocation.method);
        if let Some(note) = revocation_note(revocation) {
            println!("  Note:          {}", note.yellow());
        }
        println!(
            "  Must-Staple:   {}",
            if revocation.must_staple {
                "Yes".green()
            } else {
                "No".normal()
            }
        );

        if self.args.scan.ocsp {
            self.display_ocsp_details(revocation);
        }
    }

    /// Display extended OCSP details
    fn display_ocsp_details(&self, revocation: &RevocationResult) {
        use crate::certificates::revocation::{RevocationMethod, RevocationStatus};

        println!("\n  {}", self.section_header("OCSP Details:"));

        println!(
            "    Must-Staple:  {}",
            if revocation.must_staple {
                "Y Required by certificate".green()
            } else {
                "No".normal()
            }
        );

        if let Some(stapling) = &revocation.ocsp_stapling_details {
            println!(
                "    Supported:    {}",
                if stapling.stapling_supported {
                    "Y Advertised by server".green()
                } else {
                    "No".yellow()
                }
            );
            println!(
                "    Stapled Resp: {}",
                if stapling.stapled_response_present {
                    "Y Present in handshake".green()
                } else {
                    "No".yellow()
                }
            );
            if let Some(valid) = stapling.stapled_response_valid {
                println!(
                    "    Validation:   {}",
                    if valid {
                        "Y Verified for this certificate".green()
                    } else {
                        "X Invalid stapled response".red()
                    }
                );
            }
            println!("    Handshake:    {}", stapling.details);
        } else {
            println!("    Stapling:     Information unavailable for this connection");
        }

        if matches!(
            revocation.method,
            RevocationMethod::OCSP | RevocationMethod::OCSPStapling
        ) {
            match revocation.status {
                RevocationStatus::Good => {
                    println!(
                        "    Response:     {} Valid certificate, not revoked",
                        "Y".green()
                    );
                }
                RevocationStatus::Revoked => {
                    println!(
                        "    Response:     {} Certificate has been REVOKED",
                        "X".red().bold()
                    );
                }
                RevocationStatus::Unknown => {
                    println!(
                        "    Response:     {} Responder doesn't know about certificate",
                        "?".yellow()
                    );
                }
                _ => {}
            }
        } else if matches!(revocation.method, RevocationMethod::CRL) {
            println!("    Method:       Certificate Revocation List (CRL)");
            // Names the CRL used and, after an inconclusive OCSP answer, why.
            println!("    Details:      {}", revocation.details);
        } else {
            println!("    Method:       None");
            println!("    OCSP:         Not configured");
        }
    }

    /// Display per-platform trust store breakdown
    pub fn display_platform_trust_breakdown(&self, platform_trust: &TrustValidationResult) {
        use crate::certificates::trust_stores::TrustStore;

        println!("\n{}", "Platform Trust Status:".cyan());

        let overall_status = self.format_overall_trust_status(platform_trust);
        println!("  Overall Trusted:  {}", overall_status);

        self.display_trusted_platforms(platform_trust);
        self.display_untrusted_platforms(platform_trust);
        self.display_per_platform_details(platform_trust, &TrustStore::all());
        self.display_per_certificate_trust(platform_trust);
    }

    /// Display per-certificate trust breakdown (chain role + recognizing platforms)
    fn display_per_certificate_trust(&self, platform_trust: &TrustValidationResult) {
        if platform_trust.per_certificate.is_empty() {
            return;
        }

        println!("\n  {}", "Per-Certificate Trust:".cyan());
        for cert in &platform_trust.per_certificate {
            let role = format!("{:?}", cert.role);
            let subject = truncate_with_ellipsis(&cert.subject, self.expand_width(50));
            let recognition = if cert.in_trust_stores {
                let names: Vec<String> = cert
                    .platforms
                    .iter()
                    .map(|store| store.to_string())
                    .collect();
                format!("in trust stores ({})", names.join(", ")).green()
            } else {
                "not in trust stores".normal()
            };
            println!("    [{:<12}] {} - {}", role, subject, recognition);
        }
    }

    /// Format overall trust status
    fn format_overall_trust_status(&self, platform_trust: &TrustValidationResult) -> ColoredString {
        if platform_trust.overall_trusted {
            if platform_trust.trusted_count == platform_trust.total_platforms {
                "Y Yes (All platforms)".green().bold()
            } else {
                "! Partial".yellow().bold()
            }
        } else {
            "X No".red().bold()
        }
    }

    /// Display trusted platforms list
    fn display_trusted_platforms(&self, platform_trust: &TrustValidationResult) {
        let trusted = platform_trust.trusted_platforms();
        if !trusted.is_empty() {
            let trusted_names: Vec<String> =
                trusted.iter().map(|store| store.to_string()).collect();
            println!("  Trusted By:       {}", trusted_names.join(", ").green());
        }
    }

    /// Display untrusted platforms list
    fn display_untrusted_platforms(&self, platform_trust: &TrustValidationResult) {
        let untrusted = platform_trust.untrusted_platforms();
        if !untrusted.is_empty() {
            let untrusted_names: Vec<String> =
                untrusted.iter().map(|store| store.to_string()).collect();
            println!("  Not Trusted By:   {}", untrusted_names.join(", ").red());
        }
    }

    /// Display detailed per-platform status
    fn display_per_platform_details(
        &self,
        platform_trust: &TrustValidationResult,
        stores: &[crate::certificates::trust_stores::TrustStore],
    ) {
        println!("\n  {}", "Per-Platform Details:".cyan());
        for store in stores {
            if let Some(status) = platform_trust.platform_status.get(store) {
                self.display_platform_trust_detail(store, status);
            }
        }
    }

    /// Display individual platform trust detail
    fn display_platform_trust_detail(
        &self,
        store: &crate::certificates::trust_stores::TrustStore,
        status: &crate::certificates::trust_stores::PlatformTrustStatus,
    ) {
        let status_symbol = format_status_indicator(status.trusted);
        let platform_name = format!("{:<18}", store.name());

        if status.trusted {
            if let Some(ref root) = status.trusted_root {
                let root_display = truncate_with_ellipsis(root, self.expand_width(50));
                println!(
                    "    {} {} - {}",
                    status_symbol,
                    platform_name.cyan(),
                    root_display.dimmed()
                );
            } else {
                println!("    {} {}", status_symbol, platform_name.cyan());
            }
        } else {
            let message_display = truncate_with_ellipsis(&status.message, self.expand_width(50));
            println!(
                "    {} {} - {}",
                status_symbol,
                platform_name.cyan(),
                message_display.dimmed()
            );
        }
    }
}

/// Why a revocation status is not a verdict (not looked up, no answer, the
/// lookups failed): the reason the JSON `details` gives, which the terminal
/// prints so an Unknown or Error status is not left unexplained.
pub(crate) fn revocation_note(revocation: &RevocationResult) -> Option<&str> {
    use crate::certificates::revocation::RevocationStatus;
    matches!(
        revocation.status,
        RevocationStatus::NotChecked | RevocationStatus::Unknown | RevocationStatus::Error
    )
    .then_some(revocation.details.as_str())
}

pub(crate) fn certificate_key_info_lines(cert: &CertificateInfo) -> Vec<String> {
    let mut lines = Vec::new();

    if let Some(key_size) = cert.public_key_size {
        let key_color = format_key_size(key_size, &cert.public_key_algorithm);
        let mut line = format!(
            "  Key Size:   {} bits ({})",
            key_color, cert.public_key_algorithm
        );
        if let Some(ref exponent) = cert.rsa_exponent {
            line.push_str(&format!(", {}", exponent));
        }
        lines.push(line);
    } else if !cert.public_key_algorithm.is_empty() {
        // Keys without a size (ML-DSA, SLH-DSA, composite, unrecognised)
        // still show their algorithm.
        let mut line = format!("  Key:        {}", cert.public_key_algorithm);
        if let Some(ref exponent) = cert.rsa_exponent {
            line.push_str(&format!(", {}", exponent));
        }
        lines.push(line);
    } else if let Some(ref exponent) = cert.rsa_exponent {
        lines.push(format!("  RSA Exponent: {}", exponent));
    }

    lines
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{CertificateChain, CertificateInfo, ValidationResult, chain_completeness};

    fn validation(trust_chain_valid: bool) -> ValidationResult {
        ValidationResult {
            verified_path: None,
            valid: trust_chain_valid,
            issues: Vec::new(),
            trust_chain_valid,
            hostname_match: true,
            not_expired: true,
            signature_valid: true,
            trusted_ca: None,
            platform_trust: None,
        }
    }

    #[test]
    fn a_chain_that_validates_to_a_stored_root_is_complete() {
        let root = CertificateInfo {
            subject: "CN=Root".to_string(),
            issuer: "CN=Root".to_string(),
            is_ca: true,
            ..Default::default()
        };
        let with_root = CertificateChain {
            certificates: vec![root],
            chain_length: 1,
            chain_size_bytes: 0,
        };
        let without_root = CertificateChain {
            certificates: Vec::new(),
            chain_length: 0,
            chain_size_bytes: 0,
        };

        let complete = chain_completeness(&with_root, &validation(false)).to_string();
        assert!(complete.contains("Yes") && !complete.contains("trust store"));
        assert!(
            chain_completeness(&without_root, &validation(true))
                .to_string()
                .contains("Yes (root from trust store)")
        );
        assert!(
            chain_completeness(&without_root, &validation(false))
                .to_string()
                .contains("No root CA")
        );
        let mut aia = validation(true);
        aia.issues
            .push(crate::certificates::validator::ValidationIssue {
                severity: crate::certificates::validator::IssueSeverity::Medium,
                issue_type: crate::certificates::validator::IssueType::ChainIncomplete,
                description: "incomplete".to_string(),
            });
        assert!(
            chain_completeness(&without_root, &aia)
                .to_string()
                .contains("downloaded through AIA")
        );
    }
}
