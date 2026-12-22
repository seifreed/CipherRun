pub(crate) fn normalize_signature_algorithm_name(value: &str) -> String {
    value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(|c| c.to_uppercase())
        .collect()
}

/// Name variants of an observed signature algorithm a configured rule value
/// may match: the whole name, each component and each adjacent pair.
///
/// The certificate parser emits OID short names such as
/// `sha256WithRSAEncryption`, which carry no separator between the hash and
/// the key algorithm: split on the `With` joiner too, so `sha1` matches
/// `sha1WithRSAEncryption` the way it matches `ecdsa-with-SHA1`.
fn signature_algorithm_aliases(value: &str) -> Vec<String> {
    let mut aliases = vec![normalize_signature_algorithm_name(value)];
    let parts: Vec<String> = value
        .split(|c: char| !c.is_ascii_alphanumeric())
        .map(normalize_signature_algorithm_name)
        .flat_map(|part| part.split("WITH").map(str::to_string).collect::<Vec<_>>())
        .filter(|part| !part.is_empty())
        .collect();
    aliases.extend(parts.iter().cloned());
    aliases.extend(parts.windows(2).map(|pair| pair.concat()));
    aliases
}

/// Whether a configured rule value (`sha1`, `SHA1-RSA`,
/// `sha1WithRSAEncryption`) names the observed signature algorithm.
pub(crate) fn signature_algorithm_matches(configured: &str, observed: &str) -> bool {
    let configured = normalize_signature_algorithm_name(configured);
    if configured.is_empty() {
        return false;
    }

    signature_algorithm_aliases(observed)
        .iter()
        .any(|alias| alias == &configured)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_bare_hashes_against_parser_oid_short_names() {
        assert!(signature_algorithm_matches("sha1", "sha1WithRSAEncryption"));
        assert!(signature_algorithm_matches("SHA1", "ecdsa-with-SHA1"));
        assert!(signature_algorithm_matches("md5", "md5WithRSAEncryption"));
        assert!(signature_algorithm_matches(
            "sha1WithRSAEncryption",
            "sha1WithRSAEncryption"
        ));
        assert!(!signature_algorithm_matches(
            "sha1",
            "sha256WithRSAEncryption"
        ));
        assert!(!signature_algorithm_matches(
            "rsa",
            "sha256WithRSAEncryption"
        ));
        // RSASSA-PSS names carry the parameter hash (parser).
        assert!(signature_algorithm_matches("sha256", "rsassa-pss-sha256"));
        assert!(signature_algorithm_matches("sha1", "rsassa-pss-sha1"));
        assert!(!signature_algorithm_matches("sha1", "rsassa-pss-sha256"));
        assert!(!signature_algorithm_matches(
            " -_ ",
            "sha1WithRSAEncryption"
        ));
    }
}
