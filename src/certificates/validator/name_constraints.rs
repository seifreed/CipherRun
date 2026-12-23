//! Name constraints (RFC 5280 §4.2.1.10) of the CAs on the issuance path,
//! applied to the leaf's DNS names and IP addresses. Browsers reject a leaf
//! whose names fall outside the subtrees a CA above it was constrained to
//! (Chrome, Firefox and Apple also enforce a constrained trust anchor), so
//! such a chain is not trusted.

use super::*;
use std::net::IpAddr;
use x509_parser::prelude::{
    FromDer, GeneralName, GeneralSubtree, NameConstraints, ParsedExtension, X509Certificate,
};

/// One leaf identity a name constraint can restrict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeafName<'a> {
    Dns(&'a str),
    Ip(IpAddr),
    /// An iPAddress SAN that is neither 4 nor 16 octets: no address, so it
    /// lies in no iPAddress subtree (a permitted range rules it out).
    MalformedIp(&'a [u8]),
}

impl LeafName<'_> {
    fn display(&self) -> String {
        match self {
            Self::Dns(name) => (*name).to_string(),
            Self::Ip(address) => address.to_string(),
            Self::MalformedIp(bytes) => format!("malformed iPAddress {bytes:02x?}"),
        }
    }

    /// Whether `base` is a subtree of this name's type, and whether it
    /// contains the name.
    fn within(&self, base: &GeneralName<'_>) -> Option<bool> {
        match (self, base) {
            (Self::Dns(name), GeneralName::DNSName(base)) => Some(dns_within(name, base)),
            (Self::Ip(address), GeneralName::IPAddress(range)) => Some(ip_within(*address, range)),
            (Self::MalformedIp(_), GeneralName::IPAddress(_)) => Some(false),
            _ => None,
        }
    }
}

/// RFC 5280 §4.2.1.10: a dNSName constraint covers the name itself and every
/// name made by adding labels on the left; a leading period (an OpenSSL and
/// browser extension) covers only the names below it, and an empty one
/// covers every name.
fn dns_within(name: &str, base: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let base = base.trim_end_matches('.').to_ascii_lowercase();
    if base.is_empty() {
        return true;
    }
    if base.starts_with('.') {
        return name.ends_with(&base);
    }
    name == base || name.ends_with(&format!(".{base}"))
}

/// An iPAddress constraint is an address followed by a mask of the same
/// length (8 octets for IPv4, 32 for IPv6).
fn ip_within(address: IpAddr, range: &[u8]) -> bool {
    let octets = match address {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    };
    if range.len() != octets.len() * 2 {
        return false;
    }
    let (network, mask) = range.split_at(octets.len());
    octets
        .iter()
        .zip(network)
        .zip(mask)
        .all(|((octet, network), mask)| octet & mask == network & mask)
}

/// The leaf's DNS and IP identities: its subjectAltName entries, or its CN
/// when it has none (the identity hostname matching falls back to). SANs
/// keep their DER type (RFC 5280 §4.2.1.10 applies dNSName constraints to
/// dNSName entries and iPAddress constraints to iPAddress entries), so a
/// dNSName that spells an address is still a DNS name; only without
/// readable DER, and for the CN, is the type read from the text.
fn leaf_names(leaf: &CertificateInfo) -> Vec<LeafName<'_>> {
    if leaf.san.is_empty() {
        return hostname_match::subject_common_name(&leaf.subject)
            .into_iter()
            .map(leaf_name_from_text)
            .collect();
    }
    match hostname_match::der_general_names(&leaf.der_bytes) {
        Some(names) => names
            .into_iter()
            .filter_map(|name| match name {
                GeneralName::DNSName(name) => Some(LeafName::Dns(name)),
                GeneralName::IPAddress(bytes) => Some(
                    hostname_match::ip_from_octets(bytes)
                        .map_or(LeafName::MalformedIp(bytes), LeafName::Ip),
                ),
                _ => None,
            })
            .collect(),
        None => leaf
            .san
            .iter()
            .map(|name| leaf_name_from_text(name))
            .collect(),
    }
}

/// A name whose type only its text tells: an address if it parses as one.
fn leaf_name_from_text(name: &str) -> LeafName<'_> {
    name.parse().map_or(LeafName::Dns(name), LeafName::Ip)
}

/// The first leaf name a CA's constraints rule out, with the reason.
fn violation(constraints: &NameConstraints<'_>, names: &[LeafName<'_>]) -> Option<String> {
    let permitted: &[GeneralSubtree<'_>] = constraints
        .permitted_subtrees
        .as_deref()
        .unwrap_or_default();
    let excluded: &[GeneralSubtree<'_>] =
        constraints.excluded_subtrees.as_deref().unwrap_or_default();
    names.iter().find_map(|name| {
        if excluded
            .iter()
            .any(|subtree| name.within(&subtree.base) == Some(true))
        {
            return Some(format!("'{}' is in an excluded subtree", name.display()));
        }
        let same_type: Vec<bool> = permitted
            .iter()
            .filter_map(|subtree| name.within(&subtree.base))
            .collect();
        (!same_type.is_empty() && !same_type.contains(&true))
            .then(|| format!("'{}' is outside the permitted subtrees", name.display()))
    })
}

impl CertificateValidator {
    /// Apply the name constraints of every certificate above the leaf on
    /// the issuance path to the leaf's names. Returns `false`, with a
    /// Critical `UntrustedCA` issue, when one of them rules a name out or
    /// its constraints cannot be read (fail closed, as clients reject a
    /// certificate whose critical extension they cannot parse).
    pub(crate) fn check_name_constraints(
        &self,
        chain: &CertificateChain,
        issues: &mut Vec<ValidationIssue>,
    ) -> bool {
        let Some(leaf) = chain.leaf() else {
            return true;
        };
        let names = leaf_names(leaf);
        let mut valid = true;
        for ca in chain.certificates.iter().skip(1) {
            let problem = match ca_name_constraints(&ca.der_bytes) {
                Ok(Some(constraints)) => violation(&constraints, &names),
                Ok(None) => None,
                Err(error) => Some(format!("its name constraints are unreadable ({error})")),
            };
            if let Some(problem) = problem {
                issues.push(ValidationIssue {
                    severity: IssueSeverity::Critical,
                    issue_type: IssueType::UntrustedCA,
                    description: format!(
                        "Chain invalid: name constraints of '{}' forbid the leaf: {problem} (RFC 5280 §4.2.1.10)",
                        ca.subject
                    ),
                });
                valid = false;
            }
        }
        valid
    }
}

/// The NameConstraints extension of a CA certificate (DER), if any. A
/// certificate without DER has none to read: the trust-chain check already
/// fails it.
fn ca_name_constraints(der: &[u8]) -> std::result::Result<Option<NameConstraints<'_>>, String> {
    if der.is_empty() {
        return Ok(None);
    }
    let (_, certificate) = X509Certificate::from_der(der).map_err(|error| error.to_string())?;
    let extension = certificate
        .get_extension_unique(&x509_parser::oid_registry::OID_X509_EXT_NAME_CONSTRAINTS)
        .map_err(|error| error.to_string())?;
    match extension.map(|extension| extension.parsed_extension()) {
        None => Ok(None),
        Some(ParsedExtension::NameConstraints(constraints)) => Ok(Some(constraints.clone())),
        Some(other) => Err(format!("{other:?}")),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificates::parser::CertificateParser;
    use rcgen::{
        BasicConstraints, CertificateParams, CidrSubnet, GeneralSubtree as Subtree, IsCa, KeyPair,
        NameConstraints as Constraints,
    };
    use std::str::FromStr;

    /// A CA constrained to `permitted`/`excluded`, the leaf it issues for
    /// `names`, and the validator's verdict on that path.
    fn verdict(
        permitted: Vec<Subtree>,
        excluded: Vec<Subtree>,
        names: &[&str],
    ) -> (bool, Vec<ValidationIssue>) {
        let mut leaf_params = CertificateParams::new(
            names
                .iter()
                .map(|name| name.to_string())
                .collect::<Vec<_>>(),
        )
        .expect("leaf params");
        verdict_for(permitted, excluded, names[0], &mut leaf_params)
    }

    /// [`verdict`] for a leaf with explicitly typed SANs, validated for
    /// `hostname`.
    fn verdict_for(
        permitted: Vec<Subtree>,
        excluded: Vec<Subtree>,
        hostname: &str,
        leaf_params: &mut CertificateParams,
    ) -> (bool, Vec<ValidationIssue>) {
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Constrained CA");
        ca_params.name_constraints = Some(Constraints {
            permitted_subtrees: permitted,
            excluded_subtrees: excluded,
        });
        let ca_key = KeyPair::generate().expect("CA key");
        let ca = ca_params.self_signed(&ca_key).expect("CA");
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let leaf_key = KeyPair::generate().expect("leaf key");
        let leaf = leaf_params.signed_by(&leaf_key, &issuer).expect("leaf");
        let chain = CertificateChain {
            certificates: vec![
                CertificateParser::parse_certificate(leaf.der()).expect("leaf parses"),
                CertificateParser::parse_certificate(ca.der()).expect("CA parses"),
            ],
            chain_length: 2,
            chain_size_bytes: 0,
        };
        // Anchored at the CA (as with --add-ca), the whole validation agrees.
        let mut validator = CertificateValidator::new(hostname.to_string());
        validator.additional_ca_entries.push(AdditionalCaEntry {
            source: "constrained".to_string(),
            subject: chain.certificates[1].subject.clone(),
            der: ca.der().to_vec(),
        });
        let result = validator.validate_chain(&chain).expect("validation");
        let mut issues = Vec::new();
        let valid = validator.check_name_constraints(&chain, &mut issues);
        assert_eq!(result.trust_chain_valid, valid, "{:?}", result.issues);
        assert_eq!(result.valid, valid, "{:?}", result.issues);
        (valid, issues)
    }

    fn dns(name: &str) -> Subtree {
        Subtree::DnsName(name.to_string())
    }

    #[test]
    fn leaf_names_outside_a_ca_constraint_break_the_chain() {
        // Permitted example.com: the name and its subdomains only.
        assert!(
            verdict(
                vec![dns("example.com")],
                vec![],
                &["www.example.com", "example.com"]
            )
            .0
        );
        let (valid, issues) = verdict(
            vec![dns("example.com")],
            vec![],
            &["www.example.com", "www.example.org"],
        );
        assert!(!valid);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].issue_type, IssueType::UntrustedCA);
        assert_eq!(issues[0].severity, IssueSeverity::Critical);
        assert!(
            issues[0]
                .description
                .contains("'www.example.org' is outside the permitted subtrees"),
            "{}",
            issues[0].description
        );
        // A suffix match must end on a label boundary.
        assert!(!verdict(vec![dns("example.com")], vec![], &["badexample.com"]).0);
        // Excluded subtrees win over permitted ones.
        let (valid, issues) = verdict(
            vec![dns("example.com")],
            vec![dns("secret.example.com")],
            &["db.secret.example.com"],
        );
        assert!(!valid);
        assert!(issues[0].description.contains("excluded subtree"));
        // A permitted IP range leaves DNS names unconstrained, and checks IPs.
        let lan = Subtree::IpAddress(CidrSubnet::from_str("10.0.0.0/8").expect("subnet"));
        assert!(verdict(vec![lan.clone()], vec![], &["www.example.com", "10.1.2.3"]).0);
        assert!(!verdict(vec![lan], vec![], &["192.168.0.1"]).0);
        // No constraints at all.
        assert!(verdict(vec![], vec![], &["anything.test"]).0);
    }

    #[test]
    fn san_types_come_from_the_der_not_the_text() {
        // A dNSName that spells an address is a DNS name: a DNS-only
        // permitted subtree rules it out.
        let mut dns_only = CertificateParams::new(Vec::<String>::new()).expect("params");
        dns_only.subject_alt_names = vec![
            rcgen::SanType::DnsName("www.example.com".try_into().expect("dns")),
            rcgen::SanType::DnsName("10.0.0.1".try_into().expect("dns")),
        ];
        let (valid, issues) = verdict_for(
            vec![dns("example.com")],
            vec![],
            "www.example.com",
            &mut dns_only,
        );
        assert!(!valid);
        assert!(
            issues[0]
                .description
                .contains("'10.0.0.1' is outside the permitted subtrees"),
            "{}",
            issues[0].description
        );

        // ...and an IP-only constraint leaves it alone, while the iPAddress
        // SAN is checked against the range. Other name types are ignored.
        let mut mixed = CertificateParams::new(Vec::<String>::new()).expect("params");
        mixed.subject_alt_names = vec![
            rcgen::SanType::DnsName("192.168.0.1".try_into().expect("dns")),
            rcgen::SanType::IpAddress("10.1.2.3".parse().expect("ip")),
            rcgen::SanType::Rfc822Name("admin@example.com".try_into().expect("email")),
        ];
        let lan = Subtree::IpAddress(CidrSubnet::from_str("10.0.0.0/8").expect("subnet"));
        assert!(verdict_for(vec![lan.clone()], vec![], "10.1.2.3", &mut mixed).0);
        let other = Subtree::IpAddress(CidrSubnet::from_str("172.16.0.0/12").expect("subnet"));
        let (valid, issues) = verdict_for(vec![other], vec![], "10.1.2.3", &mut mixed);
        assert!(!valid);
        assert!(issues[0].description.contains("'10.1.2.3'"));

        // An iPAddress SAN of the wrong length lies in no IP range.
        let mut malformed = crate::certificates::revocation::cert_with_raw_extension_der(
            "2.5.29.17",
            &[0x30, 0x07, 0x87, 0x05, 1, 2, 3, 4, 5],
        );
        malformed.san = vec!["unused".to_string()];
        let names = leaf_names(&malformed);
        assert_eq!(names, vec![LeafName::MalformedIp(&[1, 2, 3, 4, 5])]);
        let range = GeneralName::IPAddress(&[0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(names[0].within(&range), Some(false));
        assert_eq!(names[0].within(&GeneralName::DNSName("")), None);
        assert!(names[0].display().contains("malformed iPAddress"));

        // Without readable DER the SAN text is all there is.
        let untyped = CertificateInfo {
            san: vec!["www.example.com".to_string(), "10.0.0.1".to_string()],
            der_bytes: vec![0x30, 0x00],
            ..Default::default()
        };
        assert_eq!(
            leaf_names(&untyped),
            vec![
                LeafName::Dns("www.example.com"),
                LeafName::Ip("10.0.0.1".parse().expect("ip"))
            ]
        );
    }

    #[test]
    fn constraint_matching_follows_rfc_5280() {
        assert!(dns_within("WWW.Example.COM.", "example.com"));
        assert!(dns_within("example.com", "example.com"));
        assert!(dns_within("any.name", ""));
        assert!(dns_within("www.example.com", ".example.com"));
        assert!(!dns_within("example.com", ".example.com"));
        assert!(!dns_within("notexample.com", "example.com"));

        let v4: IpAddr = "192.0.2.7".parse().unwrap();
        assert!(ip_within(v4, &[192, 0, 2, 0, 255, 255, 255, 0]));
        assert!(!ip_within(v4, &[198, 51, 100, 0, 255, 255, 255, 0]));
        // An IPv6 range never contains an IPv4 address (and vice versa).
        assert!(!ip_within(v4, &[0; 32]));
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let mut documentation = [0u8; 32];
        documentation[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        documentation[16..20].copy_from_slice(&[0xff; 4]);
        assert!(ip_within(v6, &documentation));
        documentation[3] = 0xb9;
        assert!(!ip_within(v6, &documentation));
        assert!(!ip_within(v6, &[192, 0, 2, 0, 255, 255, 255, 0]));

        // Constraints of other name types do not restrict DNS names.
        let email = GeneralName::RFC822Name("example.com");
        assert_eq!(LeafName::Dns("www.example.org").within(&email), None);
    }

    #[test]
    fn the_cn_is_constrained_when_the_leaf_has_no_san() {
        let leaf = CertificateInfo {
            subject: "CN=www.example.org, O=Example".to_string(),
            ..Default::default()
        };
        assert_eq!(leaf_names(&leaf), vec![LeafName::Dns("www.example.org")]);
        let leaf = CertificateInfo {
            subject: "O=No CN".to_string(),
            ..Default::default()
        };
        assert!(leaf_names(&leaf).is_empty());
    }

    #[test]
    fn unreadable_or_absent_constraints() {
        assert_eq!(ca_name_constraints(&[]).map(|nc| nc.is_none()), Ok(true));
        assert!(ca_name_constraints(&[0x30, 0x00]).is_err());
        // Two nameConstraints extensions (RFC 5280 §4.2 allows one) are
        // unreadable, so the check fails closed.
        let duplicated = crate::certificates::revocation::cert_with_raw_extensions_der(&[
            ("2.5.29.30", &[0x30, 0x00]),
            ("2.5.29.30", &[0x30, 0x00]),
        ]);
        let error = ca_name_constraints(&duplicated.der_bytes).expect_err("duplicate extensions");
        assert!(error.contains("duplicate"), "{error}");

        // An unparseable CA certificate fails the check closed.
        let leaf = CertificateInfo {
            san: vec!["www.example.com".to_string()],
            ..Default::default()
        };
        let broken_ca = CertificateInfo {
            subject: "CN=Broken CA".to_string(),
            der_bytes: vec![0x30, 0x00],
            ..Default::default()
        };
        let chain = CertificateChain {
            certificates: vec![leaf, broken_ca],
            chain_length: 2,
            chain_size_bytes: 0,
        };
        let validator = CertificateValidator::new("www.example.com".to_string());
        let mut issues = Vec::new();
        assert!(!validator.check_name_constraints(&chain, &mut issues));
        assert!(issues[0].description.contains("unreadable"));
        // A name constraints extension that does not parse.
        let malformed = crate::certificates::revocation::cert_with_raw_extension_der(
            "2.5.29.30",
            &[0x04, 0x01],
        );
        assert!(ca_name_constraints(&malformed.der_bytes).is_err());
        let empty = CertificateChain {
            certificates: Vec::new(),
            chain_length: 0,
            chain_size_bytes: 0,
        };
        assert!(validator.check_name_constraints(&empty, &mut issues));
    }
}
