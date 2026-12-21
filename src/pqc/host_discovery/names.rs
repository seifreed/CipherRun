// Sibling-host name normalisation and registrable-domain scoping.
//
// The registrable domain (eTLD+1) comes from the Public Suffix List compiled
// into the binary by the `psl` crate, so `co.uk`, `com.au` and every other
// multi-label ICANN suffix is handled, and so are the list's private-section
// entries (`github.io`, `herokuapp.com`, `blogspot.com`, ...): there each
// customer name (`alice.github.io`) is its own registrable domain, exactly
// as browsers scope cookies, so discovery never wanders into other
// customers' hosts. A TLD missing from the list falls back to the PSL
// default rule (`*`): the last label is the suffix. Names are compared in
// their ASCII (punycode) form; Unicode input is converted with IDNA first.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use super::DiscoverySource;

/// Registrable domain (eTLD+1) of `host`, or `None` for IP literals,
/// single-label names and names that are themselves a public suffix.
pub fn registrable_domain(host: &str) -> Option<String> {
    let host = normalize_name(host)?;
    psl::domain_str(&host).map(str::to_string)
}

/// Lowercase (punycode-encode Unicode labels), trim, drop a trailing dot and
/// a leading `*.` wildcard label, and reject anything that is not a valid DNS hostname (IP literals, e-mail
/// addresses, embedded wildcards).
pub fn normalize_name(raw: &str) -> Option<String> {
    let name = to_ascii_name(raw.trim().trim_end_matches('.'))?;
    let name = name.strip_prefix("*.").unwrap_or(&name);
    if name.is_empty()
        || name.contains(['*', '@'])
        || !name.contains('.')
        || name.parse::<IpAddr>().is_ok()
        || crate::security::validate_hostname(name).is_err()
    {
        return None;
    }
    Some(name.to_string())
}

/// Lowercase ASCII form of `name`; Unicode names are IDNA-encoded
/// (`bücher.de` becomes `xn--bcher-kva.de`), invalid ones are dropped.
fn to_ascii_name(name: &str) -> Option<String> {
    if name.is_ascii() {
        return Some(name.to_ascii_lowercase());
    }
    match url::Host::parse(name).ok()? {
        url::Host::Domain(ascii) => Some(ascii),
        _ => None,
    }
}

/// Distinct names in `raw_names` that normalise to a valid hostname inside
/// `domain`, other than `exclude`.
pub fn in_scope_names(raw_names: &[String], domain: &str, exclude: &str) -> BTreeSet<String> {
    raw_names
        .iter()
        .filter_map(|raw| normalize_name(raw))
        .filter(|name| name != exclude && is_within_domain(name, domain))
        .collect()
}

/// Whether `name` equals `domain` or is a subdomain of it.
pub fn is_within_domain(name: &str, domain: &str) -> bool {
    name == domain
        || name
            .strip_suffix(domain)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Accumulates candidate names from every source, deduplicated and scoped to
/// the registrable domain, remembering which sources produced each name.
#[derive(Debug, Default)]
pub struct CandidateSet {
    names: BTreeMap<String, Vec<DiscoverySource>>,
}

impl CandidateSet {
    /// Add raw names from `source`; returns how many distinct in-scope names
    /// they held.
    pub fn add(
        &mut self,
        source: DiscoverySource,
        raw_names: &[String],
        domain: &str,
        exclude: &str,
    ) -> usize {
        let accepted = in_scope_names(raw_names, domain, exclude);
        for name in &accepted {
            let sources = self.names.entry(name.clone()).or_default();
            if !sources.contains(&source) {
                sources.push(source);
            }
        }
        accepted.len()
    }

    pub fn len(&self) -> usize {
        self.names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// Candidates in probe priority order: names backed by more sources first,
    /// then names seen on the scanned certificate or in MX before CT-only
    /// names, then shorter names, then alphabetical.
    pub fn into_prioritized(self) -> Vec<(String, Vec<DiscoverySource>)> {
        let mut entries: Vec<_> = self
            .names
            .into_iter()
            .map(|(name, mut sources)| {
                sources.sort();
                (name, sources)
            })
            .collect();
        entries.sort_by(|(a_name, a_sources), (b_name, b_sources)| {
            b_sources
                .len()
                .cmp(&a_sources.len())
                .then_with(|| b_sources.iter().max().cmp(&a_sources.iter().max()))
                .then_with(|| a_name.len().cmp(&b_name.len()))
                .then_with(|| a_name.cmp(b_name))
        });
        entries
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrable_domain_handles_simple_multi_label_and_invalid_hosts() {
        assert_eq!(
            registrable_domain("www.Example.COM."),
            Some("example.com".into())
        );
        assert_eq!(
            registrable_domain("example.com"),
            Some("example.com".into())
        );
        assert_eq!(
            registrable_domain("a.b.example.co.uk"),
            Some("example.co.uk".into())
        );
        assert_eq!(registrable_domain("co.uk"), None);
        assert_eq!(registrable_domain("localhost"), None);
        assert_eq!(
            registrable_domain("shop.example.com.au"),
            Some("example.com.au".into())
        );
        assert_eq!(registrable_domain("com.au"), None);
        // Suffixes the old two-label heuristic got wrong.
        assert_eq!(
            registrable_domain("www.city.kawasaki.jp"),
            Some("city.kawasaki.jp".into())
        );
        assert_eq!(
            registrable_domain("a.example.gov.br"),
            Some("example.gov.br".into())
        );
        assert_eq!(registrable_domain("192.0.2.1"), None);
        assert_eq!(registrable_domain("::1"), None);
    }

    #[test]
    fn private_psl_entries_make_each_customer_its_own_domain() {
        assert_eq!(
            registrable_domain("docs.alice.github.io"),
            Some("alice.github.io".into())
        );
        assert_eq!(
            registrable_domain("myapp.herokuapp.com"),
            Some("myapp.herokuapp.com".into())
        );
        assert_eq!(registrable_domain("github.io"), None);
        assert!(!is_within_domain("bob.github.io", "alice.github.io"));
    }

    #[test]
    fn idn_and_unknown_tlds_use_punycode_and_the_default_rule() {
        assert_eq!(
            registrable_domain("www.Bücher.de"),
            Some("xn--bcher-kva.de".into())
        );
        assert_eq!(
            registrable_domain("www.xn--bcher-kva.de"),
            Some("xn--bcher-kva.de".into())
        );
        // .рф (xn--p1ai) and the multi-label IDN suffix 公司.cn.
        assert_eq!(
            registrable_domain("www.пример.рф"),
            Some("xn--e1afmkfd.xn--p1ai".into())
        );
        assert_eq!(
            registrable_domain("mail.example.xn--55qx5d.cn"),
            Some("example.xn--55qx5d.cn".into())
        );
        assert_eq!(
            registrable_domain("a.b.example.unknowntld"),
            Some("example.unknowntld".into())
        );
        assert!(url::Host::parse("bad\u{0}name.\u{e9}x").is_err());
        assert_eq!(normalize_name("bad\u{0}name.\u{e9}x"), None);
    }

    #[test]
    fn non_ascii_ip_like_names_are_rejected() {
        // Full-width digits normalise to an IPv4 literal under IDNA.
        assert!(matches!(
            url::Host::parse("\u{ff11}.\u{ff12}.\u{ff13}.\u{ff14}"),
            Ok(url::Host::Ipv4(_))
        ));
        assert_eq!(normalize_name("\u{ff11}.\u{ff12}.\u{ff13}.\u{ff14}"), None);
    }

    #[test]
    fn normalize_name_strips_wildcards_and_rejects_non_hostnames() {
        assert_eq!(
            normalize_name(" *.API.example.com. "),
            Some("api.example.com".into())
        );
        assert_eq!(
            normalize_name("mail.example.com"),
            Some("mail.example.com".into())
        );
        assert_eq!(normalize_name("a.*.example.com"), None);
        assert_eq!(normalize_name("admin@example.com"), None);
        assert_eq!(normalize_name("example"), None);
        assert_eq!(normalize_name(""), None);
        assert_eq!(normalize_name("203.0.113.9"), None);
        assert_eq!(normalize_name("bad name.example.com"), None);
    }

    #[test]
    fn domain_scope_requires_a_label_boundary() {
        assert!(is_within_domain("example.com", "example.com"));
        assert!(is_within_domain("api.example.com", "example.com"));
        assert!(!is_within_domain("badexample.com", "example.com"));
        assert!(!is_within_domain("example.com.evil.net", "example.com"));
    }

    #[test]
    fn candidate_set_records_a_repeated_source_once() {
        let mut set = CandidateSet::default();
        let names = vec!["api.example.com".to_string()];
        for _ in 0..2 {
            set.add(
                DiscoverySource::Mx,
                &names,
                "example.com",
                "www.example.com",
            );
        }
        assert_eq!(
            set.into_prioritized(),
            vec![("api.example.com".to_string(), vec![DiscoverySource::Mx])]
        );
    }

    #[test]
    fn candidate_set_dedupes_scopes_and_prioritizes() {
        let mut set = CandidateSet::default();
        assert!(set.is_empty());
        let ct = vec![
            "*.example.com".to_string(),
            "zeta.example.com".to_string(),
            "www.example.com".to_string(),
            "other.net".to_string(),
            "api.example.com".to_string(),
        ];
        assert_eq!(
            set.add(
                DiscoverySource::CertificateTransparency,
                &ct,
                "example.com",
                "www.example.com"
            ),
            3
        );
        let san = vec!["API.example.com".to_string(), "api.example.com".to_string()];
        assert_eq!(
            set.add(
                DiscoverySource::CertificateSan,
                &san,
                "example.com",
                "www.example.com"
            ),
            1
        );
        let mx = vec!["mx.example.com".to_string()];
        assert_eq!(
            set.add(DiscoverySource::Mx, &mx, "example.com", "www.example.com"),
            1
        );
        assert_eq!(set.len(), 4);

        let ordered: Vec<_> = set.into_prioritized();
        let names: Vec<&str> = ordered.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "api.example.com",
                "mx.example.com",
                "example.com",
                "zeta.example.com"
            ]
        );
        assert_eq!(
            ordered[0].1,
            [
                DiscoverySource::CertificateTransparency,
                DiscoverySource::CertificateSan
            ]
        );
    }
}
