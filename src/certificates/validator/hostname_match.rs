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
    cert: &CertificateInfo,
    issues: &mut Vec<ValidationIssue>,
) {
    let description = if cert.san.is_empty() {
        format!(
            "Certificate hostname mismatch. Expected: {expected_hostname}, but the certificate has no subjectAltName; clients do not match the subject Common Name (RFC 9525, CA/B Forum BR 7.1.2.7.12)"
        )
    } else {
        format!(
            "Certificate hostname mismatch. Expected: {}, Got SANs: {:?}",
            expected_hostname, cert.san
        )
    };
    issues.push(ValidationIssue {
        severity: IssueSeverity::Critical,
        issue_type: IssueType::HostnameMismatch,
        description,
    });
}

/// Lower-case `name` without its trailing root dot (RFC 1034).
fn normalized(name: &str) -> String {
    let lower = name.trim().to_lowercase();
    lower.strip_suffix('.').unwrap_or(&lower).to_string()
}

/// Whether a wildcard may stand for the first label of a name under
/// `domain`. Chrome (`X509Certificate::VerifyHostname`) refuses wildcards
/// whose remainder is an ICANN public suffix (`*.com`, `*.co.uk`) or a bare
/// TLD, as CA/B Forum BR 3.2.2.6 forbids issuing them, while private
/// registries (`*.appspot.com`, `*.github.io`) stay allowed.
fn wildcard_allowed_under(domain: &str) -> bool {
    domain.contains('.')
        && !psl::suffix(domain.as_bytes()).is_some_and(|suffix| {
            suffix.as_bytes() == domain.as_bytes() && suffix.typ() == Some(psl::Type::Icann)
        })
}

/// `presented` (a SAN dNSName or CN) names `reference`: exactly, or as a
/// wildcard that is the whole left-most label and stands for exactly one
/// non-empty label (RFC 6125 §6.4.3; no partial wildcards, no bare domain).
/// `public_suffix_rule` applies [`wildcard_allowed_under`].
fn presented_name_matches(presented: &str, reference: &str, public_suffix_rule: bool) -> bool {
    let presented = normalized(presented);
    if presented == reference {
        return true;
    }
    let Some(domain) = presented.strip_prefix("*.") else {
        return false;
    };
    if !domain.contains('.') || (public_suffix_rule && !wildcard_allowed_under(domain)) {
        return false;
    }
    reference
        .strip_suffix(domain)
        .and_then(|prefix| prefix.strip_suffix('.'))
        .is_some_and(|label| !label.is_empty() && !label.contains('.'))
}

impl CertificateValidator {
    /// Check that the leaf names the scanned host as browsers do: an IP
    /// target against the iPAddress SANs, a name against the dNSName SANs,
    /// never the subject Common Name (Chrome since 58, Firefox since 101,
    /// Apple since iOS 13/macOS 10.15, RFC 9525 §6.3), and no wildcard over
    /// a public suffix.
    pub(crate) fn check_hostname(
        &self,
        cert: &CertificateInfo,
        issues: &mut Vec<ValidationIssue>,
    ) -> bool {
        let reference = normalized(&self.hostname);
        // An IP address is an iPAddress identity (RFC 6125 §6.2.1): compare
        // addresses, not strings, so "2001:db8:0:0::1" matches the SAN
        // "2001:db8::1", and never let a DNS wildcard match an address.
        if let Ok(address) = reference
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
        {
            return self.check_ip_hostname(address, cert, issues);
        }
        let matched = cert
            .san
            .iter()
            .any(|san| presented_name_matches(san, &reference, true));
        if !matched {
            push_hostname_mismatch(&self.hostname, cert, issues);
        }
        matched
    }

    /// RFC 7672 §3.2.3 name check for DANE-TA(2): the DNS-IDs, or the CN-ID
    /// only when the certificate has no subjectAltName; wildcards are the
    /// whole first label (no public-suffix rule: the TLSA record, not a
    /// WebPKI CA, vouches for the name).
    pub(crate) fn matches_dane_reference_identifier(&self, cert: &CertificateInfo) -> bool {
        let reference = normalized(&self.hostname);
        if cert.san.is_empty() {
            return subject_common_name(&cert.subject)
                .is_some_and(|cn| presented_name_matches(cn, &reference, false));
        }
        cert.san
            .iter()
            .any(|san| presented_name_matches(san, &reference, false))
    }

    /// Match an IP-address target against the certificate's IP SANs by
    /// address value (never the CN, as for names).
    fn check_ip_hostname(
        &self,
        address: std::net::IpAddr,
        cert: &CertificateInfo,
        issues: &mut Vec<ValidationIssue>,
    ) -> bool {
        let same_address = |name: &str| name.trim().parse::<std::net::IpAddr>() == Ok(address);
        let matched = match ip_address_sans(&cert.der_bytes) {
            Some(addresses) => addresses.contains(&address),
            None => cert.san.iter().any(|san| same_address(san)),
        };
        if !matched {
            push_hostname_mismatch(&self.hostname, cert, issues);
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

    /// Browsers never match the subject CN (Chrome 58, Firefox 101, Apple,
    /// RFC 9525): a certificate without SANs names no host, whatever its CN.
    #[test]
    fn test_hostname_never_falls_back_to_the_common_name() {
        for (subject, hostname) in [
            ("CN=example.com,O=Test", "example.com"),
            ("CN=*.example.com", "api.example.com"),
            ("CN=192.0.2.1", "192.0.2.1"),
            ("CN=2001:db8::1", "2001:db8:0::1"),
        ] {
            let validator = CertificateValidator::new(hostname.to_string());
            let mut issues = Vec::new();
            assert!(
                !validator.check_hostname(&test_cert(subject, &[]), &mut issues),
                "{subject}"
            );
            assert_eq!(issues.len(), 1, "{subject}");
            assert_eq!(issues[0].issue_type, IssueType::HostnameMismatch);
            assert_eq!(issues[0].severity, IssueSeverity::Critical);
            assert!(issues[0].description.contains("no subjectAltName"));
        }
    }

    /// DANE-TA name checks (RFC 7672 §3.2.3) use the CN-ID only without
    /// SANs, with one-label left-most wildcards.
    #[test]
    fn test_dane_reference_identifier_uses_the_cn_only_without_sans() {
        let matches = |subject: &str, san: &[&str], hostname: &str| {
            CertificateValidator::new(hostname.to_string())
                .matches_dane_reference_identifier(&test_cert(subject, san))
        };
        for subject in [
            "CN=example.com,O=Test",
            "C=US, O=Test, CN = example.com",
            "CN=example.com/O=Test",
            "CN=EXAMPLE.com.",
        ] {
            assert!(matches(subject, &[], "example.com"), "{subject}");
        }
        assert!(matches("CN=*.example.com", &[], "mx.example.com"));
        // Wildcards over a public suffix are a WebPKI rule, not RFC 7672's.
        assert!(matches("CN=*.co.uk", &[], "mx.co.uk"));
        for (subject, hostname) in [
            ("CN=example.com..", "example.com"),
            ("CN=*.example.com", "a.mx.example.com"),
            ("CN=*.example.com", "example.com"),
            ("CN=*.", "mx.example.com"),
            ("CN=*.com", "example.com"),
            ("O=Example", "example.com"),
            ("malformed", "example.com"),
        ] {
            assert!(!matches(subject, &[], hostname), "{subject} {hostname}");
        }
        // With DNS-IDs the CN-ID is not considered.
        assert!(!matches(
            "CN=example.com",
            &["mx.example.com"],
            "example.com"
        ));
        assert!(matches("CN=other", &["*.example.com"], "mx.example.com"));
    }

    /// Chrome refuses wildcards over an ICANN public suffix or a bare TLD
    /// and allows them under private registries (CA/B Forum BR 3.2.2.6).
    #[test]
    fn test_wildcards_over_public_suffixes_never_match() {
        for (san, hostname, expected) in [
            ("*.co.uk", "example.co.uk", false),
            ("*.com", "example.com", false),
            ("*.ck", "example.ck", false),
            ("*.foo.ck", "example.foo.ck", false),
            ("*.localdomain", "host.localdomain", false),
            ("*.example.co.uk", "www.example.co.uk", true),
            ("*.appspot.com", "app.appspot.com", true),
            ("*.github.io", "user.github.io", true),
            ("*.corp.internal", "host.corp.internal", true),
            ("w*.example.com", "www.example.com", false),
            ("*.example.com.", "www.example.com.", true),
        ] {
            let validator = CertificateValidator::new(hostname.to_string());
            let mut issues = Vec::new();
            assert_eq!(
                validator.check_hostname(&test_cert("CN=unused", &[san]), &mut issues),
                expected,
                "{san} {hostname}"
            );
            assert_eq!(issues.is_empty(), expected, "{san} {hostname}");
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
