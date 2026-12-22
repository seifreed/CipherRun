// Does the server insist on post-quantum key exchange?
//
// The negotiation probe (`group_negotiation`) offers X25519MLKEM768 first, so
// a server that merely follows the client's order still looks post-quantum.
// This check sends the `classical-first` profile: x25519 listed before
// X25519MLKEM768 and an x25519 key share only. A server that prefers the
// hybrid group answers with a HelloRetryRequest asking for X25519MLKEM768
// ("insists on PQ"); one that follows the client answers with an x25519
// ServerHello. The verdict also uses the first probe: an x25519 answer only
// means "follows the client" when the server is known to accept
// X25519MLKEM768.
//
// A server that does not accept x25519 must ask for another group whatever
// it prefers, so for it the probe lists the strongest classical group it
// accepts (P-256, then P-384, P-521, x448) before the hybrids, with a key
// share for that group only (`CLASSICAL_FIRST_FALLBACKS`).

use super::group_negotiation::{
    CLASSICAL_FIRST, ClientGroupProfile, GroupNegotiationResult, GroupSource,
};
use serde::{Deserialize, Serialize};

const EVENT_ASSESSED: &str = "pqc.server_group_preference.assessed";
const EVENT_MERGED: &str = "pqc.server_group_preference.merged";
const HYBRID: &str = "X25519MLKEM768";
/// Recommendation prefix; distinct from the negotiation probe's
/// "Group preference: " so neither replaces the other.
const RECOMMENDATION: &str = "Server group preference: ";

/// What the server does when the client lists a classical group first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerGroupPreferenceVerdict {
    /// The server selected a hybrid group (HelloRetryRequest) although the
    /// client listed a classical group first (x25519, or the fallback group)
    /// and sent a key share for it only.
    InsistsOnPq,
    /// The server accepts a hybrid group the client offered but negotiated
    /// the classical group listed first.
    FollowsClient,
    /// The server negotiated a classical group in both probes, also when the
    /// client offered X25519MLKEM768 first.
    ClassicalOnly,
    /// TLS 1.2 reply: there is no post-quantum group to prefer.
    NotApplicable,
    /// No group could be read, or whether the server accepts X25519MLKEM768
    /// is unknown.
    Inconclusive,
}

impl ServerGroupPreferenceVerdict {
    pub fn label(self) -> &'static str {
        match self {
            Self::InsistsOnPq => "Server insists on PQ",
            Self::FollowsClient => "Follows the client",
            Self::ClassicalOnly => "Classical only",
            Self::NotApplicable => "Not applicable (TLS 1.2)",
            Self::Inconclusive => "Inconclusive",
        }
    }

    /// Merge order: the least post-quantum verdict wins.
    fn rank(self) -> u8 {
        match self {
            Self::ClassicalOnly => 0,
            Self::NotApplicable => 1,
            Self::FollowsClient => 2,
            Self::Inconclusive => 3,
            Self::InsistsOnPq => 4,
        }
    }
}

/// Result of the `classical-first` probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerGroupPreference {
    pub verdict: ServerGroupPreferenceVerdict,
    pub detail: String,
    /// The `classical-first` probe; in a merged result, that of the address
    /// whose verdict was kept.
    pub probe: GroupNegotiationResult,
    /// Per-address results sorted by address, when several were probed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<ServerGroupPreference>,
    /// Addresses of a merged result that follow the client.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub follows_client_addresses: Vec<String>,
}

impl ServerGroupPreference {
    /// Classify `probe`; `accepts_hybrid` says whether the server is known to
    /// accept X25519MLKEM768 (`Some(false)`: it negotiated a classical group
    /// even when X25519MLKEM768 was offered first).
    pub fn classify(probe: GroupNegotiationResult, accepts_hybrid: Option<bool>) -> Self {
        Self::classify_for(probe, &CLASSICAL_FIRST, accepts_hybrid, None)
    }

    /// Classify `probe`, sent with `profile`, knowing whether the server
    /// accepts the profile's classical group at all (`accepts_classical`;
    /// `Some(false)`: group enumeration measured it unsupported). A server
    /// that rejects that group must ask for another one, so a
    /// HelloRetryRequest to a hybrid shows no preference.
    pub fn classify_for(
        probe: GroupNegotiationResult,
        profile: &ClientGroupProfile,
        accepts_hybrid: Option<bool>,
        accepts_classical: Option<bool>,
    ) -> Self {
        use ServerGroupPreferenceVerdict as V;
        let group = probe.label();
        let classical = profile.classical_group();
        let hybrids = profile.hybrid_groups();
        let hybrids = match hybrids.as_slice() {
            [single] => single.to_string(),
            several => format!("one of {}", several.join(", ")),
        };
        // TLS 1.2 replies are read from the ServerKeyExchange, or carry a
        // "TLS 1.2 ..." detail when no group could be read.
        let tls12 = probe.via == Some(GroupSource::ServerKeyExchange)
            || probe
                .detail
                .as_deref()
                .is_some_and(|d| d.starts_with("TLS 1.2"));
        let (verdict, detail) = match (tls12, probe.post_quantum, accepts_hybrid) {
            (true, _, _) => (
                V::NotApplicable,
                format!("TLS 1.2 reply ({group}): no post-quantum group to prefer"),
            ),
            (false, Some(true), _) if accepts_classical == Some(false) => (
                V::Inconclusive,
                format!(
                    "the server chose {group}, but it does not accept {classical}, so the {classical}-first client shows no preference"
                ),
            ),
            (false, Some(true), _) => (
                V::InsistsOnPq,
                format!(
                    "the server chose {group} although the client listed {classical} first and sent a key share for {classical} only"
                ),
            ),
            (false, Some(false), Some(true)) => (
                V::FollowsClient,
                format!(
                    "the server accepts {hybrids} but negotiated {group} for a client listing {classical} first"
                ),
            ),
            (false, Some(false), Some(false)) => (
                V::ClassicalOnly,
                format!(
                    "the server negotiated {group}, and a classical group also when {HYBRID} was offered first"
                ),
            ),
            (false, Some(false), None) => (
                V::Inconclusive,
                format!("the server negotiated {group}; whether it accepts {hybrids} is unknown"),
            ),
            (false, None, _) => (V::Inconclusive, format!("no group could be read ({group})")),
        };
        let result = Self {
            verdict,
            detail,
            probe,
            addresses: Vec::new(),
            follows_client_addresses: Vec::new(),
        };
        log_assessed(&result);
        result
    }

    /// The probed address, or a placeholder when none was resolved.
    pub fn address_label(&self) -> &str {
        self.probe.address_label()
    }

    /// Combine per-address results: the least post-quantum verdict wins (the
    /// first address in address order among equals), every address that
    /// follows the client is listed, merged inputs are flattened and a
    /// duplicated address is kept once. `None` without input; a single
    /// address is returned unchanged.
    pub fn merge<'a>(results: impl IntoIterator<Item = &'a Self>) -> Option<Self> {
        Self::merge_results(results.into_iter().collect())
    }

    /// Non-generic body of [`Self::merge`].
    fn merge_results(results: Vec<&Self>) -> Option<Self> {
        let mut entries: Vec<Self> = results
            .into_iter()
            .flat_map(|result| {
                if result.addresses.is_empty() {
                    vec![result.clone()]
                } else {
                    result.addresses.clone()
                }
            })
            .collect();
        entries.sort_by_key(|entry| {
            let address = entry.probe.address.as_deref();
            let parsed = address.and_then(|a| a.parse::<std::net::SocketAddr>().ok());
            (parsed, address.map(str::to_string), entry.verdict.rank())
        });
        entries.dedup_by(|later, kept| later.probe.address == kept.probe.address);
        let representative = entries.iter().min_by_key(|e| e.verdict.rank())?.clone();
        if entries.len() < 2 {
            return Some(representative);
        }
        let per_address: Vec<String> = entries
            .iter()
            .map(|e| format!("{} {}", e.address_label(), e.verdict.label()))
            .collect();
        let follows_client_addresses: Vec<String> = entries
            .iter()
            .filter(|e| e.verdict == ServerGroupPreferenceVerdict::FollowsClient)
            .map(|e| e.address_label().to_string())
            .collect();
        let detail = format!(
            "{} addresses probed: {}. {}: {}",
            entries.len(),
            per_address.join("; "),
            representative.address_label(),
            representative.detail
        );
        log_merged(&representative, entries.len());
        Some(Self {
            detail,
            addresses: entries,
            follows_client_addresses,
            ..representative
        })
    }
}

impl super::PqcReadinessAssessment {
    /// Classify the probe sent with `profile` against what is known about
    /// the server's support for the profile's hybrid groups (enumerated
    /// groups and the negotiation probe, which must be recorded first) and
    /// for its classical group (`accepts_classical`, from group enumeration),
    /// and record it.
    pub fn apply_server_group_preference(
        &mut self,
        probe: GroupNegotiationResult,
        profile: &ClientGroupProfile,
        accepts_classical: Option<bool>,
    ) {
        let hybrids = profile.hybrid_groups();
        let offered = |group: &str| hybrids.contains(&group);
        let accepts_hybrid = if self.pq_safe_groups.iter().any(|g| offered(g)) {
            Some(true)
        } else {
            self.negotiated_group.as_ref().and_then(|n| {
                n.post_quantum
                    .map(|_| n.negotiated_group.as_deref().is_some_and(offered))
            })
        };
        self.record_server_group_preference(ServerGroupPreference::classify_for(
            probe,
            profile,
            accepts_hybrid,
            accepts_classical,
        ));
    }

    /// Record a classified (or merged) result, replacing an earlier one and
    /// its recommendation. A server that follows the client gets a
    /// recommendation; the score is not changed.
    pub fn record_server_group_preference(&mut self, result: ServerGroupPreference) {
        self.recommendations
            .retain(|recommendation| !recommendation.starts_with(RECOMMENDATION));
        if result.verdict == ServerGroupPreferenceVerdict::FollowsClient {
            let addresses = if result.follows_client_addresses.is_empty() {
                String::new()
            } else {
                format!(" on {}", result.follows_client_addresses.join(", "))
            };
            // The x25519-first client offers only X25519MLKEM768; the
            // fallback client (P-256, ...) offers every hybrid.
            let classical = result.probe.label();
            let hybrid = if classical == "x25519" {
                HYBRID
            } else {
                "a post-quantum hybrid group"
            };
            self.recommendations.push(format!(
                "{RECOMMENDATION}the server accepts {hybrid} but negotiates {classical}{addresses} when the client lists {classical} first. Prefer {hybrid} on the server even when the client lists a classical group first, so PQ-capable clients are not left on classical key exchange."
            ));
        }
        self.sync_hndl_recommendation(result.verdict);
        self.server_group_preference = Some(result);
    }

    /// Word the hybrid HNDL finding after the measured preference: a server
    /// that insists on the hybrid group is not told to prefer it. A later
    /// (merged) verdict that no longer insists restores the generic advice.
    fn sync_hndl_recommendation(&mut self, verdict: ServerGroupPreferenceVerdict) {
        use super::readiness::{HNDL_HYBRID_INSISTS_RECOMMENDATION, HNDL_HYBRID_RECOMMENDATION};
        let wording = if verdict == ServerGroupPreferenceVerdict::InsistsOnPq {
            HNDL_HYBRID_INSISTS_RECOMMENDATION
        } else {
            HNDL_HYBRID_RECOMMENDATION
        };
        for recommendation in &mut self.recommendations {
            if recommendation == HNDL_HYBRID_RECOMMENDATION
                || recommendation == HNDL_HYBRID_INSISTS_RECOMMENDATION
            {
                *recommendation = wording.to_string();
            }
        }
    }
}

// ponytail: one-line helpers keep each event on a single measurable line.
#[rustfmt::skip]
fn log_assessed(result: &ServerGroupPreference) { tracing::info!(event_name = EVENT_ASSESSED, verdict = ?result.verdict, client_profile = %result.probe.client_profile, outcome = ?result.probe.outcome, negotiated_group = result.probe.negotiated_group.as_deref().unwrap_or("none"), "Server group preference assessed with a classical-first client"); }

#[rustfmt::skip]
fn log_merged(result: &ServerGroupPreference, addresses: usize) { tracing::info!(event_name = EVENT_MERGED, verdict = ?result.verdict, addresses, "Server group preference merged across addresses"); }

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "server_group_preference_tests.rs"]
mod tests;
