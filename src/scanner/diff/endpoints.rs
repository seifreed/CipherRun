// Per-address protocol, cipher and grade changes of multi-IP scans

use super::{
    EndpointChange, RatingSnapshot, ScanResults, SetDiff, compared_set, incomplete_cipher_lists,
    inconclusive_protocols, protocols, push_set, rating, rating_change, rating_transition,
    reached_endpoints,
};
use std::collections::{BTreeMap, BTreeSet};

/// What the aggregate sections of a diff compared and found, for the
/// per-address comparison. History comparisons (`--compare`, `--changes`)
/// build it from the stored aggregate rows.
pub(crate) struct AggregateChanges<'a> {
    pub(crate) protocols: &'a SetDiff,
    pub(crate) ciphers: &'a SetDiff,
    pub(crate) protocols_compared: bool,
    pub(crate) ciphers_compared: bool,
    pub(crate) rating: Option<(&'a RatingSnapshot, &'a RatingSnapshot)>,
}

/// What one address of a multi-IP scan measured, in the labels its changes
/// report: a JSON result's per-address results, or the per-address rows a
/// stored scan keeps.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct EndpointSnapshot {
    /// Supported protocols; `None` when the address's protocols were not
    /// measured.
    pub(crate) protocols: Option<BTreeSet<String>>,
    /// Protocols whose test ended inconclusive.
    pub(crate) inconclusive_protocols: BTreeSet<String>,
    /// Accepted suites as `(protocol, suite)`; `None` when the address's
    /// suites were not enumerated.
    pub(crate) ciphers: Option<BTreeSet<(String, String)>>,
    /// Protocols whose cipher list failed probes may have left incomplete.
    pub(crate) incomplete_cipher_lists: BTreeSet<String>,
    pub(crate) rating: Option<RatingSnapshot>,
}

impl EndpointSnapshot {
    fn of_scan(results: &ScanResults) -> Self {
        Self {
            protocols: (!results.protocols.is_empty())
                .then(|| protocols(results, &BTreeSet::new())),
            inconclusive_protocols: inconclusive_protocols(results),
            ciphers: (!results.ciphers.is_empty()).then(|| {
                results
                    .ciphers
                    .iter()
                    .flat_map(|(protocol, summary)| {
                        summary
                            .supported_ciphers
                            .iter()
                            .map(move |cipher| (format!("{protocol:?}"), cipher.iana_name.clone()))
                    })
                    .collect()
            }),
            incomplete_cipher_lists: incomplete_cipher_lists(results),
            rating: rating(results),
        }
    }

    /// Supported protocols, leaving out those in `skip`.
    fn protocols(&self, skip: &BTreeSet<String>) -> BTreeSet<String> {
        self.protocols
            .iter()
            .flatten()
            .filter(|protocol| !skip.contains(*protocol))
            .cloned()
            .collect()
    }

    /// Accepted suites as `<protocol>:<suite>`, leaving out the protocols in
    /// `skip`.
    fn ciphers(&self, skip: &BTreeSet<String>) -> BTreeSet<String> {
        self.ciphers
            .iter()
            .flatten()
            .filter(|(protocol, _)| !skip.contains(protocol))
            .map(|(protocol, suite)| format!("{protocol}:{suite}"))
            .collect()
    }
}

/// Protocol, cipher and grade changes of every address both scans reached
/// ([`EndpointChange`]). Sections an address measured in one scan only, and
/// its inconclusive protocols or incomplete cipher lists, are listed in
/// `not_compared` with ` on <address>`.
pub(super) fn endpoint_changes(
    previous: &ScanResults,
    current: &ScanResults,
    aggregate: &AggregateChanges<'_>,
    not_compared: &mut Vec<String>,
) -> Vec<EndpointChange> {
    let snapshots = |results| {
        reached_endpoints(results)
            .into_iter()
            .map(|(endpoint, address)| (endpoint, EndpointSnapshot::of_scan(address)))
            .collect()
    };
    compare_endpoints(
        &snapshots(previous),
        &snapshots(current),
        aggregate,
        not_compared,
    )
}

/// The rule of [`endpoint_changes`] over the addresses' snapshots: only
/// addresses both scans reached are compared, a change every compared address
/// made the way the aggregate did is left to the aggregate, and a new address
/// is left to the worst-case aggregate.
pub(crate) fn compare_endpoints(
    previous: &BTreeMap<String, EndpointSnapshot>,
    current: &BTreeMap<String, EndpointSnapshot>,
    aggregate: &AggregateChanges<'_>,
    not_compared: &mut Vec<String>,
) -> Vec<EndpointChange> {
    let mut changes: Vec<EndpointChange> = current
        .iter()
        .filter_map(|(endpoint, after)| {
            let before = previous.get(endpoint)?;
            Some(endpoint_change(
                endpoint.clone(),
                before,
                after,
                aggregate,
                not_compared,
            ))
        })
        .collect();
    drop_lockstep_changes(&mut changes, aggregate);
    changes.retain(|change| {
        !(change.protocols.added.is_empty()
            && change.protocols.removed.is_empty()
            && change.ciphers.added.is_empty()
            && change.ciphers.removed.is_empty()
            && change.previous_rating.is_none())
    });
    changes
}

/// One address's changes, before changes made in lockstep are dropped.
fn endpoint_change(
    endpoint: String,
    previous: &EndpointSnapshot,
    current: &EndpointSnapshot,
    aggregate: &AggregateChanges<'_>,
    not_compared: &mut Vec<String>,
) -> EndpointChange {
    let mut measured_by_both = |section: &str,
                                aggregate_compared: bool,
                                before: bool,
                                after: bool| {
        if aggregate_compared && before != after {
            #[rustfmt::skip]
                tracing::debug!(event_name = "scan_diff.section_not_compared", section, endpoint = endpoint.as_str(), outcome = "measured_by_one_scan", "An address section was measured by only one scan; not compared");
            not_compared.push(format!("{section} on {endpoint}"));
        }
        aggregate_compared && before && after
    };
    let protocols_compared = measured_by_both(
        "protocols",
        aggregate.protocols_compared,
        previous.protocols.is_some(),
        current.protocols.is_some(),
    );
    let ciphers_compared = measured_by_both(
        "ciphers",
        aggregate.ciphers_compared,
        previous.ciphers.is_some(),
        current.ciphers.is_some(),
    );
    let uncertain_protocols: BTreeSet<String> = previous
        .inconclusive_protocols
        .union(&current.inconclusive_protocols)
        .cloned()
        .collect();
    let uncertain_ciphers: BTreeSet<String> = previous
        .incomplete_cipher_lists
        .union(&current.incomplete_cipher_lists)
        .cloned()
        .chain(uncertain_protocols.iter().cloned())
        .collect();
    for (section, compared, uncertain) in [
        ("protocols", protocols_compared, &uncertain_protocols),
        ("ciphers", ciphers_compared, &uncertain_ciphers),
    ] {
        if compared {
            not_compared.extend(
                uncertain
                    .iter()
                    .map(|protocol| format!("{section}.{protocol} on {endpoint}")),
            );
        }
    }
    let (previous_rating, current_rating) = match rating_change(&previous.rating, &current.rating) {
        Some((before, after)) => (Some(before.clone()), Some(after.clone())),
        None => (None, None),
    };
    EndpointChange {
        protocols: compared_set(
            protocols_compared,
            previous.protocols(&uncertain_protocols),
            current.protocols(&uncertain_protocols),
        ),
        ciphers: compared_set(
            ciphers_compared,
            previous.ciphers(&uncertain_ciphers),
            current.ciphers(&uncertain_ciphers),
        ),
        previous_rating,
        current_rating,
        endpoint,
    }
}

/// The values `pick` reports on every address that the aggregate reported
/// too (`reported`).
fn lockstep(
    changes: &[EndpointChange],
    pick: fn(&EndpointChange) -> &Vec<String>,
    reported: &[String],
) -> BTreeSet<String> {
    reported
        .iter()
        .filter(|value| changes.iter().all(|change| pick(change).contains(value)))
        .cloned()
        .collect()
}

/// Drops the changes every compared address made exactly as the aggregate
/// did (TLS 1.0 disabled everywhere, one grade change on every backend):
/// the aggregate sections already report them once.
fn drop_lockstep_changes(changes: &mut [EndpointChange], aggregate: &AggregateChanges<'_>) {
    let protocols_added = lockstep(
        changes,
        |change| &change.protocols.added,
        &aggregate.protocols.added,
    );
    let protocols_removed = lockstep(
        changes,
        |change| &change.protocols.removed,
        &aggregate.protocols.removed,
    );
    let ciphers_added = lockstep(
        changes,
        |change| &change.ciphers.added,
        &aggregate.ciphers.added,
    );
    let ciphers_removed = lockstep(
        changes,
        |change| &change.ciphers.removed,
        &aggregate.ciphers.removed,
    );
    let rating_lockstep = aggregate.rating.is_some_and(|(before, after)| {
        changes.iter().all(|change| {
            change.previous_rating.as_ref() == Some(before)
                && change.current_rating.as_ref() == Some(after)
        })
    });
    for change in changes {
        change
            .protocols
            .added
            .retain(|value| !protocols_added.contains(value));
        change
            .protocols
            .removed
            .retain(|value| !protocols_removed.contains(value));
        change
            .ciphers
            .added
            .retain(|value| !ciphers_added.contains(value));
        change
            .ciphers
            .removed
            .retain(|value| !ciphers_removed.contains(value));
        if rating_lockstep {
            change.previous_rating = None;
            change.current_rating = None;
        }
    }
}

pub(crate) fn push_endpoint_change(lines: &mut Vec<String>, change: &EndpointChange) {
    let endpoint = &change.endpoint;
    push_set(
        lines,
        &format!("Protocols added on {endpoint}"),
        &change.protocols.added,
    );
    push_set(
        lines,
        &format!("Protocols removed on {endpoint}"),
        &change.protocols.removed,
    );
    push_set(
        lines,
        &format!("Ciphers added on {endpoint}"),
        &change.ciphers.added,
    );
    push_set(
        lines,
        &format!("Ciphers removed on {endpoint}"),
        &change.ciphers.removed,
    );
    if let (Some(previous), Some(current)) = (&change.previous_rating, &change.current_rating) {
        lines.push(format!(
            "Rating on {endpoint}: {}",
            rating_transition(previous, current)
        ));
    }
}
