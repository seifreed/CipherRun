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

/// Endpoints of `new` whose leaf changed in a way the representative leaf
/// does not show, in endpoint order: an endpoint both scans reached whose
/// leaf differs, unless it changed exactly as the representative leaf did (a
/// renewal on every address is one change, not one per address), and an
/// endpoint only the newer scan reached that serves a leaf the older scan did
/// not observe anywhere. New endpoints are compared only when the older scan
/// recorded endpoints, since a scan without them holds no other backend's
/// leaf. Shared by `--compare`/`--changes` and `diff`.
pub(crate) fn changed_endpoints<'a>(
    old: &EndpointLeafFingerprints<'_>,
    new: &EndpointLeafFingerprints<'a>,
) -> Vec<&'a str> {
    let representative_change = (old.representative, new.representative);
    let known: HashSet<&str> = old
        .representative
        .into_iter()
        .chain(old.endpoints.values().copied())
        .collect();
    new.endpoints
        .iter()
        .filter(|(endpoint, current)| match old.endpoints.get(*endpoint) {
            Some(previous) => {
                previous != *current && (Some(*previous), Some(**current)) != representative_change
            }
            None => !old.endpoints.is_empty() && !known.contains(**current),
        })
        .map(|(endpoint, _)| *endpoint)
        .collect()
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
        assert!(changed_endpoints(&old, &new).is_empty());
    }

    #[test]
    fn an_endpoint_that_changed_on_its_own_is_reported() {
        let old = leaves(Some("a"), &[("192.0.2.1", "a"), ("192.0.2.2", "a")]);
        let new = leaves(Some("a"), &[("192.0.2.1", "a"), ("192.0.2.2", "weak")]);
        assert_eq!(changed_endpoints(&old, &new), ["192.0.2.2"]);
    }

    #[test]
    fn a_new_endpoint_is_reported_only_with_an_unknown_leaf_and_endpoint_history() {
        let old = leaves(Some("a"), &[("192.0.2.1", "a"), ("192.0.2.2", "b")]);
        let new = leaves(
            Some("a"),
            &[("192.0.2.1", "a"), ("192.0.2.3", "b"), ("192.0.2.4", "c")],
        );
        assert_eq!(changed_endpoints(&old, &new), ["192.0.2.4"]);
        // An older scan without endpoints holds no other backend's leaf.
        let legacy = leaves(Some("a"), &[]);
        assert!(changed_endpoints(&legacy, &new).is_empty());
    }
}
