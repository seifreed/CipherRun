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

use super::group_negotiation::{GroupNegotiationResult, GroupSource};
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
    /// The server selected X25519MLKEM768 (HelloRetryRequest) although the
    /// client listed x25519 first and sent an x25519 key share.
    InsistsOnPq,
    /// The server accepts X25519MLKEM768 but negotiated x25519 for this client.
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
        Self::classify_with_x25519(probe, accepts_hybrid, None)
    }

    /// [`Self::classify`] knowing whether the server accepts x25519 at all
    /// (`Some(false)`: group enumeration measured it unsupported). A server
    /// that rejects x25519 must ask for another group, so a HelloRetryRequest
    /// to the hybrid shows no preference: a client listing a classical group
    /// the server does accept (P-256) first may still get that group.
    pub fn classify_with_x25519(
        probe: GroupNegotiationResult,
        accepts_hybrid: Option<bool>,
        accepts_x25519: Option<bool>,
    ) -> Self {
        use ServerGroupPreferenceVerdict as V;
        let group = probe.label();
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
            (false, Some(true), _) if accepts_x25519 == Some(false) => (
                V::Inconclusive,
                format!(
                    "the server chose {group}, but it does not accept x25519, so the x25519-first client shows no preference"
                ),
            ),
            (false, Some(true), _) => (
                V::InsistsOnPq,
                format!(
                    "the server chose {group} although the client listed x25519 first and sent an x25519 key share only"
                ),
            ),
            (false, Some(false), Some(true)) => (
                V::FollowsClient,
                format!(
                    "the server accepts {HYBRID} but negotiated {group} for a client listing x25519 first"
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
                format!("the server negotiated {group}; whether it accepts {HYBRID} is unknown"),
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
    /// Classify the `classical-first` probe against what is known about the
    /// server's X25519MLKEM768 support (enumerated groups and the negotiation
    /// probe, which must be recorded first) and its x25519 support
    /// (`accepts_x25519`, from group enumeration), and record it.
    pub fn apply_server_group_preference(
        &mut self,
        probe: GroupNegotiationResult,
        accepts_x25519: Option<bool>,
    ) {
        let accepts_hybrid = if self.pq_safe_groups.iter().any(|g| g == HYBRID) {
            Some(true)
        } else {
            self.negotiated_group.as_ref().and_then(|n| {
                n.post_quantum
                    .map(|_| n.negotiated_group.as_deref() == Some(HYBRID))
            })
        };
        self.record_server_group_preference(ServerGroupPreference::classify_with_x25519(
            probe,
            accepts_hybrid,
            accepts_x25519,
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
            self.recommendations.push(format!(
                "{RECOMMENDATION}the server accepts {HYBRID} but negotiates x25519{addresses} when the client lists x25519 first. Prefer {HYBRID} on the server even when the client lists a classical group first, so PQ-capable clients are not left on classical key exchange."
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
fn log_assessed(result: &ServerGroupPreference) { tracing::info!(event_name = EVENT_ASSESSED, verdict = ?result.verdict, outcome = ?result.probe.outcome, negotiated_group = result.probe.negotiated_group.as_deref().unwrap_or("none"), "Server group preference assessed with a classical-first client"); }

#[rustfmt::skip]
fn log_merged(result: &ServerGroupPreference, addresses: usize) { tracing::info!(event_name = EVENT_MERGED, verdict = ?result.verdict, addresses, "Server group preference merged across addresses"); }

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "server_group_preference_tests.rs"]
mod tests;
