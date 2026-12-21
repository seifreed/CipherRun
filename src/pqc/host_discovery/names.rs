// Sibling-host name normalisation and registrable-domain scoping.
//
// No public-suffix-list crate is a dependency, so the registrable domain is
// derived with a small heuristic: the last two labels, or the last three when
// the last two form a well-known multi-label public suffix (`co.uk`,
// `com.au`, ...). Suffixes outside the built-in list (for example private
// registries such as `github.io`) are treated as ordinary domains, which can
// make the scope wider or narrower than a full PSL lookup would.

use std::collections::BTreeMap;
use std::net::IpAddr;

use super::DiscoverySource;

/// Multi-label public suffixes recognised by the registrable-domain heuristic.
const MULTI_LABEL_SUFFIXES: &[&str] = &[
    "ac.jp", "ac.uk", "co.in", "co.jp", "co.kr", "co.nz", "co.uk", "co.za", "com.ar", "com.au",
    "com.br", "com.cn", "com.hk", "com.mx", "com.sg", "com.tr", "com.tw", "gov.uk", "ne.jp",
    "net.au", "net.br", "or.jp", "org.au", "org.br", "org.uk",
];

/// Registrable domain (eTLD+1) of `host`, or `None` for IP literals and
/// single-label names.
pub fn registrable_domain(host: &str) -> Option<String> {
    let host = normalize_name(host)?;
    // normalize_name only accepts dotted names, so there are always two labels.
    let labels: Vec<&str> = host.split('.').collect();
    let last_two = labels[labels.len() - 2..].join(".");
    if MULTI_LABEL_SUFFIXES.contains(&last_two.as_str()) {
        return (labels.len() >= 3).then(|| labels[labels.len() - 3..].join("."));
    }
    Some(last_two)
}

/// Lowercase, trim, drop a trailing dot and a leading `*.` wildcard label, and
/// reject anything that is not a valid DNS hostname (IP literals, e-mail
/// addresses, embedded wildcards).
pub fn normalize_name(raw: &str) -> Option<String> {
    let name = raw.trim().trim_end_matches('.').to_ascii_lowercase();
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
        let mut accepted = std::collections::BTreeSet::new();
        for name in raw_names.iter().filter_map(|raw| normalize_name(raw)) {
            if name == exclude || !is_within_domain(&name, domain) {
                continue;
            }
            accepted.insert(name.clone());
            let sources = self.names.entry(name).or_default();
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
        assert_eq!(registrable_domain("192.0.2.1"), None);
        assert_eq!(registrable_domain("::1"), None);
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
