use super::*;

/// The first CN value of a DN string (e.g. "CN=example.com, O=corp"),
/// without surrounding whitespace, or `None` when there is none.
pub(super) fn subject_common_name(subject: &str) -> Option<&str> {
    subject.split([',', '/']).find_map(|part| {
        let (key, value) = part.split_once('=')?;
        key.trim().eq_ignore_ascii_case("cn").then(|| value.trim())
    })
}

/// The typed subjectAltNames of a certificate (DER): empty without the
/// extension, `None` without DER or when it does not parse, where the
/// untyped SAN list is all there is.
pub(super) fn der_general_names(der: &[u8]) -> Option<Vec<x509_parser::prelude::GeneralName<'_>>> {
    use x509_parser::prelude::{FromDer, X509Certificate};
    if der.is_empty() {
        return None;
    }
    let parsed = X509Certificate::from_der(der).map_err(|error| error.to_string());
    let san = parsed.and_then(|(_, cert)| {
        cert.subject_alternative_name()
            .map(|san| {
                san.map(|san| san.value.general_names.clone())
                    .unwrap_or_default()
            })
            .map_err(|error| error.to_string())
    });
    match san {
        Ok(names) => Some(names),
        Err(error) => {
            #[rustfmt::skip]
            tracing::debug!(event_name = "certificate.san_unreadable", error = %error, "Certificate SANs unreadable; using the parsed SAN list");
            None
        }
    }
}

/// The iPAddress subjectAltNames of a certificate (DER). An address written
/// as a dNSName is no IP identity (RFC 6125 §6.2.1; browsers reject it), so
/// only these may match an IP target. `None` without readable DER.
fn ip_address_sans(der: &[u8]) -> Option<Vec<std::net::IpAddr>> {
    use x509_parser::prelude::GeneralName;
    der_general_names(der).map(|names| {
        names
            .iter()
            .filter_map(|name| match name {
                GeneralName::IPAddress(bytes) => ip_from_octets(bytes),
                _ => None,
            })
            .collect()
    })
}

pub(super) fn ip_from_octets(bytes: &[u8]) -> Option<std::net::IpAddr> {
    match bytes.len() {
        4 => <[u8; 4]>::try_from(bytes).ok().map(std::net::IpAddr::from),
        16 => <[u8; 16]>::try_from(bytes).ok().map(std::net::IpAddr::from),
        _ => None,
    }
}

fn push_hostname_mismatch(
    expected_hostname: &str,
    sans: &[String],
    issues: &mut Vec<ValidationIssue>,
) {
    issues.push(ValidationIssue {
        severity: IssueSeverity::Critical,
        issue_type: IssueType::HostnameMismatch,
        description: format!(
            "Certificate hostname mismatch. Expected: {}, Got SANs: {:?}",
            expected_hostname, sans
        ),
    });
}

impl CertificateValidator {
    /// Check hostname match
    pub(crate) fn check_hostname(
        &self,
        cert: &CertificateInfo,
        issues: &mut Vec<ValidationIssue>,
    ) -> bool {
        // Check CN and SAN
        // Normalize hostname: convert to lowercase and remove trailing dot (FQDN format)
        // Per RFC 1034, a trailing dot represents the DNS root and should be stripped
        // for comparison with certificate SANs which don't include the root dot.
        let hostname_lower = self.hostname.to_lowercase();
        let hostname_lower = hostname_lower.strip_suffix('.').unwrap_or(&hostname_lower);
        let hostname_lower = hostname_lower.to_string();

        // An IP address is an iPAddress identity (RFC 6125 §6.2.1): compare
        // addresses, not strings, so "2001:db8:0:0::1" matches the SAN
        // "2001:db8::1", and never let a DNS wildcard match an address.
        if let Ok(address) = hostname_lower
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
        {
            return self.check_ip_hostname(address, cert, issues);
        }

        // Check Subject Alternative Names
        for san in &cert.san {
            // Also normalize SANs by removing trailing dots for comparison
            let san_normalized = san.to_lowercase();
            let san_normalized = san_normalized.strip_suffix('.').unwrap_or(&san_normalized);

            if san_normalized == hostname_lower {
                return true;
            }

            // Check wildcard match
            // Wildcard certificates like "*.example.com" should match "www.example.com"
            // but NOT "sub.www.example.com" (only one level)
            // and NOT "example.com" (bare domain - wildcard does NOT match bare domain)
            if let Some(san_domain) = san_normalized.strip_prefix("*.") {
                // Wildcard domain must be non-empty and contain at least one dot
                // (e.g., "example.com" from "*.example.com", not "" from "*." or "com" from "*.com")
                if san_domain.is_empty() || !san_domain.contains('.') {
                    continue;
                }
                // Check if hostname ends with the domain part (e.g., ".example.com")
                let domain_suffix = format!(".{}", san_domain);
                if let Some(prefix) = hostname_lower.strip_suffix(&domain_suffix) {
                    // Wildcard matches exactly one label (no dots in prefix)
                    if !prefix.is_empty() && !prefix.contains('.') {
                        return true;
                    }
                }
                // NOTE: Wildcard certificates do NOT match the bare domain.
                // If the cert has "*.example.com", it does NOT match "example.com".
                // The bare domain must be explicitly listed in SANs if needed.
            }
        }

        if !cert.san.is_empty() {
            push_hostname_mismatch(&self.hostname, &cert.san, issues);
            return false;
        }

        // Check Common Name in subject (exact match or wildcard with DN boundary)
        let subject_lower = cert.subject.to_lowercase();
        if let Some(cn_value) = subject_common_name(&subject_lower) {
            // Normalize trailing dot (FQDN format) to match the normalized hostname
            let cn_value = cn_value.strip_suffix('.').unwrap_or(cn_value);
            if cn_value == hostname_lower {
                return true;
            }
            // Apply wildcard matching when CN is e.g. "*.example.com"
            if let Some(wildcard_domain) = cn_value
                .strip_prefix("*.")
                .filter(|d| !d.is_empty() && d.contains('.'))
            {
                let domain_suffix = format!(".{}", wildcard_domain);
                if let Some(prefix) = hostname_lower.strip_suffix(&domain_suffix)
                    && !prefix.is_empty()
                    && !prefix.contains('.')
                {
                    return true;
                }
            }
        }

        push_hostname_mismatch(&self.hostname, &cert.san, issues);

        false
    }

    /// Match an IP-address target against the certificate's IP SANs (or, when
    /// the certificate has no SAN at all, its CN) by address value.
    fn check_ip_hostname(
        &self,
        address: std::net::IpAddr,
        cert: &CertificateInfo,
        issues: &mut Vec<ValidationIssue>,
    ) -> bool {
        let same_address = |name: &str| name.trim().parse::<std::net::IpAddr>() == Ok(address);
        let matched = if cert.san.is_empty() {
            subject_common_name(&cert.subject.to_lowercase()).is_some_and(same_address)
        } else if let Some(addresses) = ip_address_sans(&cert.der_bytes) {
            addresses.contains(&address)
        } else {
            cert.san.iter().any(|san| same_address(san))
        };
        if !matched {
            push_hostname_mismatch(&self.hostname, &cert.san, issues);
        }
        matched
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn test_cert(subject: &str, san: &[&str]) -> CertificateInfo {
        CertificateInfo {
            subject: subject.to_string(),
            issuer: "CN=CA".to_string(),
            serial_number: "123".to_string(),
            not_before: "2024-01-01".to_string(),
            not_after: "2025-01-01".to_string(),
            expiry_countdown: None,
            signature_algorithm: "sha256WithRSAEncryption".to_string(),
            public_key_algorithm: "rsaEncryption".to_string(),
            public_key_size: Some(2048),
            rsa_exponent: None,
            san: san.iter().map(|name| name.to_string()).collect(),
            is_ca: false,
            key_usage: vec![],
            extended_key_usage: vec![],
            extended_validation: false,
            ev_oids: vec![],
            pin_sha256: None,
            fingerprint_sha256: None,
            debian_weak_key: None,
            aia_url: None,
            certificate_transparency: None,
            der_bytes: vec![],
        }
    }

    /// RFC 5280 §4.2 allows one instance of an extension: two SAN
    /// extensions leave the typed SAN list unreadable.
    #[test]
    fn test_duplicate_san_extensions_are_unreadable() {
        let san = [&[0x30, 0x0d, 0x82, 0x0b][..], b"example.com"].concat();
        let cert = crate::certificates::revocation::cert_with_raw_extensions_der(&[
            ("2.5.29.17", &san),
            ("2.5.29.17", &san),
        ]);
        assert!(der_general_names(&cert.der_bytes).is_none());
        let single =
            crate::certificates::revocation::cert_with_raw_extension_der("2.5.29.17", &san);
        assert_eq!(
            der_general_names(&single.der_bytes).map(|names| names.len()),
            Some(1)
        );
    }

    #[test]
    fn test_ip_hostname_matches_ip_sans_by_address() {
        let cert = test_cert("CN=unused", &["*.0.0.1", "example.com", "2001:db8::1"]);
        for (hostname, expected) in [
            ("2001:db8:0:0:0:0:0:1", true),
            ("[2001:DB8::1]", true),
            ("2001:db8::2", false),
            // A DNS wildcard never matches an address.
            ("10.0.0.1", false),
        ] {
            let validator = CertificateValidator::new(hostname.to_string());
            let mut issues = Vec::new();
            assert_eq!(
                validator.check_hostname(&cert, &mut issues),
                expected,
                "{hostname}"
            );
            assert_eq!(issues.is_empty(), expected, "{hostname}");
        }

        // With the certificate's DER only iPAddress SANs are IP identities:
        // an address written as a dNSName does not match.
        let key = rcgen::KeyPair::generate().expect("key");
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
        params.subject_alt_names = vec![
            rcgen::SanType::DnsName("10.0.0.1".try_into().expect("dns name")),
            rcgen::SanType::IpAddress("192.0.2.1".parse().expect("ip")),
            rcgen::SanType::IpAddress("2001:db8::1".parse().expect("ip")),
        ];
        let der = params.self_signed(&key).expect("cert").der().to_vec();
        let typed = crate::certificates::parser::CertificateParser::parse_certificate(&der)
            .expect("parses");
        assert!(typed.san.contains(&"10.0.0.1".to_string()));
        for (hostname, expected) in [
            ("10.0.0.1", false),
            ("192.0.2.1", true),
            ("2001:db8::1", true),
        ] {
            let validator = CertificateValidator::new(hostname.to_string());
            let mut issues = Vec::new();
            assert_eq!(
                validator.check_hostname(&typed, &mut issues),
                expected,
                "{hostname}"
            );
        }
        // Unreadable DER falls back to the parsed SAN list.
        let mut unreadable = test_cert("CN=unused", &["192.0.2.9"]);
        unreadable.der_bytes = vec![0x30, 0x00];
        let validator = CertificateValidator::new("192.0.2.9".to_string());
        assert!(validator.check_hostname(&unreadable, &mut Vec::new()));
        assert_eq!(ip_from_octets(&[1, 2, 3]), None);

        // Without any SAN the CN is compared by address as well.
        let validator = CertificateValidator::new("2001:db8:0::1".to_string());
        let mut issues = Vec::new();
        assert!(validator.check_hostname(&test_cert("CN=2001:db8::1", &[]), &mut issues));
        assert!(!validator.check_hostname(&test_cert("CN=*.db8::1", &[]), &mut issues));
    }

    #[test]
    fn test_wildcard_hostname_match() {
        let cert = test_cert("CN=unused", &["*.example.com"]);

        // Wildcard should match subdomain
        let validator = CertificateValidator::new("api.example.com".to_string());
        let mut issues = Vec::new();
        assert!(validator.check_hostname(&cert, &mut issues));

        // Wildcard should NOT match sub-subdomain (multiple levels)
        let validator = CertificateValidator::new("a.b.example.com".to_string());
        let mut issues = Vec::new();
        assert!(!validator.check_hostname(&cert, &mut issues));
        assert!(!issues.is_empty());

        // Wildcard should NOT match bare domain (this is the key fix)
        let validator = CertificateValidator::new("example.com".to_string());
        let mut issues = Vec::new();
        assert!(!validator.check_hostname(&cert, &mut issues));
        assert!(!issues.is_empty());
    }

    #[test]
    fn test_wildcard_with_bare_domain_sans() {
        // Test cert with both wildcard and bare domain in SANs
        let cert = test_cert("CN=unused", &["*.example.com", "example.com"]);

        // Both subdomain and bare domain should match
        let validator = CertificateValidator::new("api.example.com".to_string());
        let mut issues = Vec::new();
        assert!(validator.check_hostname(&cert, &mut issues));

        let validator = CertificateValidator::new("example.com".to_string());
        let mut issues = Vec::new();
        assert!(validator.check_hostname(&cert, &mut issues));
    }

    #[test]
    fn test_hostname_matching() {
        let cert = test_cert("CN=example.com", &["example.com", "www.example.com"]);

        let validator = CertificateValidator::new("example.com".to_string());
        let mut issues = Vec::new();

        assert!(validator.check_hostname(&cert, &mut issues));
        assert!(issues.is_empty());
    }

    #[test]
    fn test_hostname_mismatch_does_not_fall_back_to_cn_when_san_exists() {
        let cert = test_cert("CN=example.com", &["other.example.com"]);

        let validator = CertificateValidator::new("example.com".to_string());
        let mut issues = Vec::new();

        assert!(!validator.check_hostname(&cert, &mut issues));
        assert!(issues.iter().any(|issue| {
            matches!(issue.issue_type, IssueType::HostnameMismatch)
                && matches!(issue.severity, IssueSeverity::Critical)
        }));
    }

    #[test]
    fn test_hostname_matches_cn_variants() {
        for subject in [
            "CN=example.com,O=Test",
            "C=US, O=Test, CN = example.com",
            "CN=example.com/O=Test",
        ] {
            let cert = test_cert(subject, &[]);
            let validator = CertificateValidator::new("example.com".to_string());
            let mut issues = Vec::new();

            assert!(validator.check_hostname(&cert, &mut issues));
            assert!(issues.is_empty());
        }
    }

    #[test]
    fn test_hostname_rejects_cn_with_multiple_trailing_dots() {
        let cert = test_cert("CN=example.com..", &[]);

        let validator = CertificateValidator::new("example.com".to_string());
        let mut issues = Vec::new();

        assert!(!validator.check_hostname(&cert, &mut issues));
        assert!(!issues.is_empty());
    }

    #[test]
    fn test_hostname_matches_single_label_cn_wildcard() {
        let cert = test_cert("CN=*.example.com", &[]);
        let validator = CertificateValidator::new("api.example.com".to_string());
        let mut issues = Vec::new();

        assert!(validator.check_hostname(&cert, &mut issues));
        assert!(issues.is_empty());
    }

    #[test]
    fn test_hostname_cn_wildcard_matches_exactly_one_label() {
        let cert = test_cert("CN=*.example.com", &[]);

        for hostname in ["a.api.example.com", "example.com"] {
            let validator = CertificateValidator::new(hostname.to_string());
            let mut issues = Vec::new();

            assert!(!validator.check_hostname(&cert, &mut issues), "{hostname}");
            assert!(!issues.is_empty());
        }
    }

    #[test]
    fn test_hostname_rejects_invalid_cn_wildcards_and_missing_cn() {
        for subject in ["CN=*.", "CN=*.com", "O=Example", "malformed"] {
            let cert = test_cert(subject, &[]);
            let validator = CertificateValidator::new("api.example.com".to_string());
            let mut issues = Vec::new();

            assert!(!validator.check_hostname(&cert, &mut issues), "{subject}");
            assert!(issues.iter().any(|issue| {
                matches!(issue.issue_type, IssueType::HostnameMismatch)
                    && matches!(issue.severity, IssueSeverity::Critical)
            }));
        }
    }

    #[test]
    fn test_hostname_rejects_invalid_san_wildcard_suffixes() {
        for san in ["*.", "*.com"] {
            let cert = test_cert("CN=api.example.com", &[san]);
            let validator = CertificateValidator::new("api.example.com".to_string());
            let mut issues = Vec::new();

            assert!(!validator.check_hostname(&cert, &mut issues), "{san}");
            assert!(
                issues
                    .iter()
                    .any(|issue| { matches!(issue.issue_type, IssueType::HostnameMismatch) })
            );
        }
    }
}
