// Per-address protocol, cipher and grade changes of multi-IP scans

use super::{
    EndpointChange, RatingSnapshot, ScanResults, SetDiff, ciphers, compared_set,
    incomplete_cipher_lists, inconclusive_protocols, protocols, push_set, rating, rating_change,
    rating_transition, reached_endpoints,
};
use std::collections::BTreeSet;

/// What the aggregate sections of a diff compared and found, for the
/// per-address comparison.
pub(super) struct AggregateChanges<'a> {
    pub(super) protocols: &'a SetDiff,
    pub(super) ciphers: &'a SetDiff,
    pub(super) protocols_compared: bool,
    pub(super) ciphers_compared: bool,
    pub(super) rating: Option<(&'a RatingSnapshot, &'a RatingSnapshot)>,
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
    let previous_endpoints = reached_endpoints(previous);
    let mut changes: Vec<EndpointChange> = reached_endpoints(current)
        .into_iter()
        .filter_map(|(endpoint, after)| {
            let before = previous_endpoints.get(&endpoint)?;
            Some(endpoint_change(
                endpoint,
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
    previous: &ScanResults,
    current: &ScanResults,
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
        !previous.protocols.is_empty(),
        !current.protocols.is_empty(),
    );
    let ciphers_compared = measured_by_both(
        "ciphers",
        aggregate.ciphers_compared,
        !previous.ciphers.is_empty(),
        !current.ciphers.is_empty(),
    );
    let uncertain_protocols: BTreeSet<String> = inconclusive_protocols(previous)
        .union(&inconclusive_protocols(current))
        .cloned()
        .collect();
    let uncertain_ciphers: BTreeSet<String> = incomplete_cipher_lists(previous)
        .union(&incomplete_cipher_lists(current))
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
    let (previous_rating, current_rating) = match rating_change(&rating(previous), &rating(current))
    {
        Some((before, after)) => (Some(before.clone()), Some(after.clone())),
        None => (None, None),
    };
    EndpointChange {
        protocols: compared_set(
            protocols_compared,
            protocols(previous, &uncertain_protocols),
            protocols(current, &uncertain_protocols),
        ),
        ciphers: compared_set(
            ciphers_compared,
            ciphers(previous, &uncertain_ciphers),
            ciphers(current, &uncertain_ciphers),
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

pub(super) fn push_endpoint_change(lines: &mut Vec<String>, change: &EndpointChange) {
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
