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
    /// Chains served for another key type (`RSA`, `<address> RSA`) that the
    /// scan could not ask for (the key type's probe failed): whether the
    /// server serves them is unknown.
    pub unprobed: HashSet<&'a str>,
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

    /// Whether the scan reached `endpoint`: an address or MX host it
    /// recorded, or one a chain of another key type stands beside.
    fn reached_endpoint(&self, endpoint: &str) -> bool {
        match key_type_chain_base(endpoint) {
            Some(base) => self.reached(base),
            None => self.endpoints.contains_key(endpoint),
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

/// Whether the representative leaf changed only because the newer scan
/// picked another of the chains the target serves: its leaf was served by an
/// endpoint of the older scan, and the older representative leaf is still
/// served by the newer scan or by an endpoint it did not reach. The
/// representative chain is the one most addresses serve (or the default one
/// of a dual-certificate server), so a backend that was not reached, a tie
/// between chains or a default certificate that switched key type moves it
/// without any endpoint changing; the endpoints are compared instead.
pub(crate) fn representative_switched(
    old: &EndpointLeafFingerprints<'_>,
    new: &EndpointLeafFingerprints<'_>,
) -> bool {
    let (Some(before), Some(after)) = (old.representative, new.representative) else {
        return false;
    };
    let still_accounted_for = new.endpoints.values().any(|leaf| *leaf == before)
        || old
            .endpoints
            .iter()
            .any(|(endpoint, leaf)| *leaf == before && !new.reached_endpoint(endpoint));
    before != after && old.endpoints.values().any(|leaf| *leaf == after) && still_accounted_for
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
///   one change, not one per address) and the representative did not just
///   switch to another served chain ([`representative_switched`]);
/// - a chain served for another key type (`RSA`, `<address> RSA`) that only
///   the newer scan recorded, beside an endpoint the older scan reached,
///   when that endpoint did not serve its leaf before (a server that added
///   an RSA certificate to its ECDSA one); one only the older scan recorded,
///   beside an endpoint the newer scan reached that no longer serves its
///   leaf, is `removed`. A leaf that only moved between an endpoint's own
///   chain and its other key types' (the server's default certificate
///   switched) is no change, and neither is a chain whose key type the
///   other scan could not ask for (its probe failed);
/// - any other endpoint only the newer scan reached that serves a leaf the
///   older scan did not observe anywhere. Those are compared only when the
///   older scan recorded endpoints, since a scan without them holds no other
///   backend's leaf.
pub(crate) fn changed_endpoints<'a>(
    old: &EndpointLeafFingerprints<'a>,
    new: &EndpointLeafFingerprints<'a>,
) -> EndpointLeafChanges<'a> {
    let representative_change = if representative_switched(old, new) {
        (None, None)
    } else {
        (old.representative, new.representative)
    };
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
                Some(_) if old.unprobed.contains(*endpoint) => false,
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
                && !new.unprobed.contains(*endpoint)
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
            unprobed: HashSet::new(),
        }
    }

    #[test]
    fn a_chain_whose_key_type_one_scan_could_not_ask_for_is_no_change() {
        // Regression: an RSA probe that failed (reset, silence) left the RSA
        // chain out of the scan, and the comparison reported "RSA
        // certificate chain no longer served" (and "now served" the other
        // way round) for a server that still served it.
        let dual = leaves(Some("ecdsa"), &[("RSA", "rsa")]);
        let mut unprobed = leaves(Some("ecdsa"), &[]);
        unprobed.unprobed.insert("RSA");
        assert_eq!(
            changed_endpoints(&dual, &unprobed),
            EndpointLeafChanges::default()
        );
        assert_eq!(
            changed_endpoints(&unprobed, &dual),
            EndpointLeafChanges::default()
        );
        // Per address; another address's probe failure does not cover it.
        let old = leaves(Some("a"), &[("192.0.2.1", "a"), ("192.0.2.1 RSA", "r")]);
        let mut new = leaves(Some("a"), &[("192.0.2.1", "a")]);
        new.unprobed.insert("192.0.2.2 RSA");
        assert_eq!(changed_endpoints(&old, &new).removed, ["192.0.2.1 RSA"]);
        new.unprobed.insert("192.0.2.1 RSA");
        assert!(changed_endpoints(&old, &new).removed.is_empty());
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

    #[test]
    fn a_representative_that_switched_to_another_served_chain_is_no_change() {
        // Regression: a multi-IP scan whose representative moved to the
        // chain another address served (one backend not reached, or a tie)
        // was reported as a replaced certificate.
        let old = leaves(Some("b"), &[("192.0.2.1", "a"), ("192.0.2.2", "b")]);
        let unreached = leaves(Some("a"), &[("192.0.2.1", "a")]);
        assert!(representative_switched(&old, &unreached));
        assert_eq!(
            changed_endpoints(&old, &unreached),
            EndpointLeafChanges::default()
        );
        let same_backends = leaves(Some("a"), &[("192.0.2.1", "a"), ("192.0.2.2", "b")]);
        assert!(representative_switched(&old, &same_backends));
        assert_eq!(
            changed_endpoints(&old, &same_backends),
            EndpointLeafChanges::default()
        );
        // The dual-certificate default that switched key type.
        assert!(representative_switched(
            &leaves(Some("ecdsa"), &[("RSA", "rsa")]),
            &leaves(Some("rsa"), &[("ECDSA", "ecdsa")])
        ));

        // An address that moved to the other chain is still its own change,
        // though it now matches the representative's move.
        let moved = leaves(Some("a"), &[("192.0.2.1", "a"), ("192.0.2.2", "a")]);
        assert!(!representative_switched(&old, &moved), "b is gone");
        let swapped = leaves(Some("a"), &[("192.0.2.1", "b"), ("192.0.2.2", "a")]);
        assert!(representative_switched(&old, &swapped));
        assert_eq!(
            changed_endpoints(&old, &swapped).changed,
            ["192.0.2.1", "192.0.2.2"]
        );
    }

    #[test]
    fn a_representative_only_another_key_type_of_a_reached_address_served_is_a_change() {
        // The older representative was the RSA chain beside 192.0.2.1; the
        // newer scan reached that address and it no longer serves it.
        let old = leaves(
            Some("rsa"),
            &[("192.0.2.1", "ecdsa"), ("192.0.2.1 RSA", "rsa")],
        );
        let new = leaves(Some("ecdsa"), &[("192.0.2.1", "ecdsa")]);
        assert!(!representative_switched(&old, &new));
    }

    #[test]
    fn a_new_or_vanished_representative_leaf_is_a_change() {
        let old = leaves(Some("a"), &[("192.0.2.1", "a"), ("192.0.2.2", "a")]);
        let renewed = leaves(Some("b"), &[("192.0.2.1", "b"), ("192.0.2.2", "b")]);
        assert!(!representative_switched(&old, &renewed));
        // The old representative is served nowhere the newer scan reached.
        let dual = leaves(Some("ecdsa"), &[("RSA", "rsa")]);
        assert!(!representative_switched(&dual, &leaves(Some("rsa"), &[])));
        assert!(!representative_switched(&leaves(None, &[]), &dual));
        assert!(!representative_switched(&dual, &dual));
    }
}
