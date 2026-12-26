// Endpoints whose leaf certificate changed between two scans

use std::collections::{BTreeMap, HashSet};

/// The leaf fingerprints one scan observed: its representative chain's leaf
/// and the leaf each endpoint of a multi-IP or `--mx` scan served.
#[derive(Debug, Default)]
pub(crate) struct EndpointLeafFingerprints<'a> {
    pub representative: Option<&'a str>,
    /// Leaf fingerprint by endpoint; empty for a single-address scan and for
    /// scans recorded before endpoints were.
    pub endpoints: BTreeMap<&'a str, &'a str>,
}

/// The endpoint a chain served for another key type stands beside: `""`
/// (the scan's representative chain) for `RSA`, `192.0.2.1` for
/// `192.0.2.1 RSA`, `mx.example.com (192.0.2.1)` for
/// `mx.example.com (192.0.2.1) RSA`; `None` for an address or MX host.
pub(crate) fn key_type_chain_base(endpoint: &str) -> Option<&str> {
    let (base, last) = endpoint.rsplit_once(' ').unwrap_or(("", endpoint));
    crate::certificates::key_type_probe::CertificateKeyType::ALL
        .iter()
        .any(|key_type| key_type.label() == last)
        .then_some(base)
}

impl<'a> EndpointLeafFingerprints<'a> {
    /// Whether the scan reached `base` (see [`key_type_chain_base`]).
    fn reached(&self, base: &str) -> bool {
        if base.is_empty() {
            self.representative.is_some()
        } else {
            self.endpoints.contains_key(base)
        }
    }

    /// The leaves `base` served: its own chain and those of its other key
    /// types.
    fn served_by(&self, base: &str) -> HashSet<&'a str> {
        let own = if base.is_empty() {
            self.representative
        } else {
            self.endpoints.get(base).copied()
        };
        own.into_iter()
            .chain(
                self.endpoints
                    .iter()
                    .filter(|(endpoint, _)| key_type_chain_base(endpoint) == Some(base))
                    .map(|(_, leaf)| *leaf),
            )
            .collect()
    }
}

/// How the leaves two scans observed differ per endpoint.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct EndpointLeafChanges<'a> {
    /// Endpoints of the newer scan whose leaf changed in a way the
    /// representative leaf does not show, in endpoint order.
    pub changed: Vec<&'a str>,
    /// Chains served for another key type that the older scan recorded and
    /// the newer one no longer serves, though it reached the endpoint they
    /// stand beside, in endpoint order.
    pub removed: Vec<&'a str>,
}

/// Endpoints whose leaf changed between two scans, by the rule shared by
/// `--compare`/`--changes` and `diff`:
/// - an endpoint both scans reached whose leaf differs, unless it changed
///   exactly as the representative leaf did (a renewal on every address is
///   one change, not one per address);
/// - a chain served for another key type (`RSA`, `<address> RSA`) that only
///   the newer scan recorded, beside an endpoint the older scan reached,
///   when that endpoint did not serve its leaf before (a server that added
///   an RSA certificate to its ECDSA one); one only the older scan recorded,
///   beside an endpoint the newer scan reached that no longer serves its
///   leaf, is `removed`. A leaf that only moved between an endpoint's own
///   chain and its other key types' (the server's default certificate
///   switched) is no change;
/// - any other endpoint only the newer scan reached that serves a leaf the
///   older scan did not observe anywhere. Those are compared only when the
///   older scan recorded endpoints, since a scan without them holds no other
///   backend's leaf.
pub(crate) fn changed_endpoints<'a>(
    old: &EndpointLeafFingerprints<'a>,
    new: &EndpointLeafFingerprints<'a>,
) -> EndpointLeafChanges<'a> {
    let representative_change = (old.representative, new.representative);
    let known: HashSet<&str> = old
        .representative
        .into_iter()
        .chain(old.endpoints.values().copied())
        .collect();
    let changed = new
        .endpoints
        .iter()
        .filter(|(endpoint, current)| match old.endpoints.get(*endpoint) {
            Some(previous) => {
                previous != *current && (Some(*previous), Some(**current)) != representative_change
            }
            None => match key_type_chain_base(endpoint) {
                Some(base) if old.reached(base) => !old.served_by(base).contains(**current),
                _ => !old.endpoints.is_empty() && !known.contains(**current),
            },
        })
        .map(|(endpoint, _)| *endpoint)
        .collect();
    let removed = old
        .endpoints
        .iter()
        .filter(|(endpoint, previous)| {
            !new.endpoints.contains_key(*endpoint)
                && key_type_chain_base(endpoint).is_some_and(|base| {
                    new.reached(base) && !new.served_by(base).contains(**previous)
                })
        })
        .map(|(endpoint, _)| *endpoint)
        .collect();
    EndpointLeafChanges { changed, removed }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn leaves<'a>(
        representative: Option<&'a str>,
        endpoints: &[(&'a str, &'a str)],
    ) -> EndpointLeafFingerprints<'a> {
        EndpointLeafFingerprints {
            representative,
            endpoints: endpoints.iter().copied().collect(),
        }
    }

    #[test]
    fn a_renewal_on_every_endpoint_is_left_to_the_representative_leaf() {
        let old = leaves(Some("a"), &[("192.0.2.1", "a"), ("192.0.2.2", "a")]);
        let new = leaves(Some("b"), &[("192.0.2.1", "b"), ("192.0.2.2", "b")]);
        assert_eq!(
            changed_endpoints(&old, &new),
            EndpointLeafChanges::default()
        );
    }

    #[test]
    fn an_endpoint_that_changed_on_its_own_is_reported() {
        let old = leaves(Some("a"), &[("192.0.2.1", "a"), ("192.0.2.2", "a")]);
        let new = leaves(Some("a"), &[("192.0.2.1", "a"), ("192.0.2.2", "weak")]);
        assert_eq!(changed_endpoints(&old, &new).changed, ["192.0.2.2"]);
    }

    #[test]
    fn a_new_endpoint_is_reported_only_with_an_unknown_leaf_and_endpoint_history() {
        let old = leaves(Some("a"), &[("192.0.2.1", "a"), ("192.0.2.2", "b")]);
        let new = leaves(
            Some("a"),
            &[("192.0.2.1", "a"), ("192.0.2.3", "b"), ("192.0.2.4", "c")],
        );
        assert_eq!(changed_endpoints(&old, &new).changed, ["192.0.2.4"]);
        // An older scan without endpoints holds no other backend's leaf.
        let legacy = leaves(Some("a"), &[]);
        assert_eq!(
            changed_endpoints(&legacy, &new),
            EndpointLeafChanges::default()
        );
    }

    #[test]
    fn another_key_types_chain_that_was_added_or_removed_is_reported() {
        // Regression: a dual RSA+ECDSA server that dropped (or added) its
        // RSA chain showed no certificate change.
        let dual = leaves(Some("ecdsa"), &[("RSA", "rsa")]);
        let single = leaves(Some("ecdsa"), &[]);
        assert_eq!(changed_endpoints(&dual, &single).removed, ["RSA"]);
        assert!(changed_endpoints(&dual, &single).changed.is_empty());
        assert_eq!(changed_endpoints(&single, &dual).changed, ["RSA"]);
        assert!(changed_endpoints(&single, &dual).removed.is_empty());

        // Per address of a multi-IP scan.
        let old = leaves(
            Some("a"),
            &[
                ("192.0.2.1", "a"),
                ("192.0.2.1 RSA", "r"),
                ("192.0.2.2", "a"),
            ],
        );
        let new = leaves(
            Some("a"),
            &[
                ("192.0.2.1", "a"),
                ("192.0.2.2", "a"),
                ("192.0.2.2 RSA", "r"),
            ],
        );
        let changes = changed_endpoints(&old, &new);
        assert_eq!(changes.removed, ["192.0.2.1 RSA"]);
        // 192.0.2.2 did not serve the RSA leaf before.
        assert_eq!(changes.changed, ["192.0.2.2 RSA"]);
    }

    #[test]
    fn a_chain_beside_an_endpoint_one_scan_did_not_reach_is_no_change() {
        let old = leaves(Some("a"), &[("192.0.2.1", "a"), ("192.0.2.1 RSA", "r")]);
        let new = leaves(Some("a"), &[("192.0.2.2", "a")]);
        assert_eq!(
            changed_endpoints(&old, &new),
            EndpointLeafChanges::default()
        );
        let no_certificate = leaves(None, &[]);
        let dual = leaves(Some("ecdsa"), &[("RSA", "rsa")]);
        assert_eq!(
            changed_endpoints(&dual, &no_certificate),
            EndpointLeafChanges::default()
        );
    }

    #[test]
    fn a_default_certificate_that_switched_key_type_is_no_change() {
        // The server now picks its RSA certificate by default and serves
        // the ECDSA one to ECDSA-only clients: the same two chains.
        let old = leaves(Some("ecdsa"), &[("RSA", "rsa")]);
        let new = leaves(Some("rsa"), &[("ECDSA", "ecdsa")]);
        assert_eq!(
            changed_endpoints(&old, &new),
            EndpointLeafChanges::default()
        );
    }

    #[test]
    fn key_type_chains_name_the_endpoint_they_stand_beside() {
        assert_eq!(key_type_chain_base("RSA"), Some(""));
        assert_eq!(key_type_chain_base("192.0.2.1 EdDSA"), Some("192.0.2.1"));
        assert_eq!(
            key_type_chain_base("mx.example.com (192.0.2.1) ECDSA"),
            Some("mx.example.com (192.0.2.1)")
        );
        assert_eq!(key_type_chain_base("192.0.2.1"), None);
        assert_eq!(key_type_chain_base("mx.example.com (192.0.2.1)"), None);
    }
}
