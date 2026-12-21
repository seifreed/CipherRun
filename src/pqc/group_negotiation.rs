// Negotiated key exchange group for a realistic modern client.
//
// Group enumeration offers one group per handshake, so it shows which groups a
// server ACCEPTS. A real client offers many groups at once in its own
// preference order, and the server picks one: that is the group the traffic is
// actually protected with. This probe sends one ClientHello that copies the
// group offer of a modern OpenSSL client and reports the group the server
// selects (ServerHello key_share, or the group a HelloRetryRequest asks for).
//
// Profile emulated: OpenSSL 3.5/3.6 built-in default (`TLS_DEFAULT_GROUP_LIST`
// in ssl/t1_lib.c, "?*X25519MLKEM768 / ?*X25519:?secp256r1 /
// ?X448:?secp384r1:?secp521r1 / ?ffdhe2048:?ffdhe3072"). Postfix, Exim, curl
// and other clients linked against OpenSSL 3.5+ send this list unless they
// override the groups. Key shares are sent for the two `*` groups:
// X25519MLKEM768 and X25519. Only the groups and key shares follow OpenSSL;
// cipher suites and other extensions are CipherRun's raw ClientHello.

use crate::protocols::groups::{X25519_MLKEM768, mlkem768_encapsulation_key};
use crate::protocols::pq_client_hello::{HelloProbeOutcome, HelloProbeResult, PqClientHelloTester};
use serde::{Deserialize, Serialize};

const X25519: u16 = 0x001d;
const EVENT_DONE: &str = "pqc.group_negotiation.completed";

/// Key shares as (group code point, key exchange bytes).
type KeyShares = Vec<(u16, Vec<u8>)>;

/// A client's key exchange group offer.
pub struct ClientGroupProfile {
    /// Stable identifier used in JSON.
    pub id: &'static str,
    pub description: &'static str,
    /// supported_groups, in the client's preference order.
    pub groups: &'static [u16],
}

/// OpenSSL 3.5+ default client groups (see the module header).
pub const OPENSSL_35_DEFAULT: ClientGroupProfile = ClientGroupProfile {
    id: "openssl-3.5-default",
    description: "OpenSSL 3.5+ default client groups (Postfix, Exim, curl built against it)",
    // X25519MLKEM768, x25519, secp256r1, x448, secp384r1, secp521r1, ffdhe2048, ffdhe3072
    groups: &[
        X25519_MLKEM768,
        X25519,
        0x0017,
        0x001e,
        0x0018,
        0x0019,
        0x0100,
        0x0101,
    ],
};

/// The group a server negotiated with a client profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupNegotiationResult {
    /// Client profile identifier, e.g. `openssl-3.5-default`.
    pub client_profile: String,
    pub client_profile_description: String,
    pub outcome: HelloProbeOutcome,
    /// Group the server selected; `None` when no TLS 1.3 key_share came back
    /// (TLS 1.2 ServerHello, alert, no reply).
    pub negotiated_group: Option<String>,
    /// The selected group is post-quantum (hybrid or pure ML-KEM).
    pub post_quantum: Option<bool>,
    /// The server answered with a HelloRetryRequest: it wants a group the
    /// client offered without a key share, costing an extra round trip.
    pub hello_retry: bool,
    pub detail: Option<String>,
}

/// Run the negotiation probe for `profile` with `tester`'s target settings.
pub async fn negotiate(
    tester: &PqClientHelloTester,
    profile: &ClientGroupProfile,
) -> GroupNegotiationResult {
    negotiate_with_shares(tester, profile, key_shares).await
}

/// `shares` is a plain function pointer so tests can make key generation fail
/// without a second compiled copy of the probe.
async fn negotiate_with_shares(
    tester: &PqClientHelloTester,
    profile: &ClientGroupProfile,
    shares: fn() -> crate::Result<KeyShares>,
) -> GroupNegotiationResult {
    let result = match shares() {
        Ok(shares) => from_probe(
            profile,
            tester.probe_group_preference(profile.groups, &shares).await,
        ),
        Err(error) => not_sent(profile, error.to_string()),
    };
    log_done(&result);
    result
}

/// X25519MLKEM768 (ML-KEM-768 key then X25519 key) and X25519 shares.
fn key_shares() -> crate::Result<KeyShares> {
    let mut hybrid = mlkem768_encapsulation_key();
    hybrid.extend_from_slice(&crate::protocols::handshake::x25519_public_key()?);
    Ok(vec![
        (X25519_MLKEM768, hybrid),
        (X25519, crate::protocols::handshake::x25519_public_key()?),
    ])
}

fn not_sent(profile: &ClientGroupProfile, detail: String) -> GroupNegotiationResult {
    GroupNegotiationResult {
        detail: Some(detail),
        ..base(profile, HelloProbeOutcome::NotSent)
    }
}

fn base(profile: &ClientGroupProfile, outcome: HelloProbeOutcome) -> GroupNegotiationResult {
    GroupNegotiationResult {
        client_profile: profile.id.to_string(),
        client_profile_description: profile.description.to_string(),
        outcome,
        negotiated_group: None,
        post_quantum: None,
        hello_retry: outcome == HelloProbeOutcome::HelloRetryRequest,
        detail: None,
    }
}

fn from_probe(profile: &ClientGroupProfile, probe: HelloProbeResult) -> GroupNegotiationResult {
    let detail = match (&probe.selected_group, probe.outcome.accepted()) {
        (Some(_), _) => probe.detail,
        (None, true) => Some(
            "ServerHello without key_share (TLS 1.2): the group is in the ServerKeyExchange, which is not read"
                .to_string(),
        ),
        (None, false) => probe.detail.or(probe.alert.map(|alert| format!("alert: {alert}"))),
    };
    GroupNegotiationResult {
        post_quantum: probe.selected_group.as_deref().map(is_post_quantum),
        negotiated_group: probe.selected_group,
        detail,
        ..base(profile, probe.outcome)
    }
}

/// Hybrid (X25519MLKEM768, SecP256r1MLKEM768, X25519Kyber768Draft00...) and
/// pure ML-KEM group names.
fn is_post_quantum(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("mlkem") || name.contains("kyber")
}

impl GroupNegotiationResult {
    /// Short label such as `X25519MLKEM768` or `no TLS 1.3 key share`.
    pub fn label(&self) -> String {
        match (&self.negotiated_group, self.outcome.accepted()) {
            (Some(group), _) if self.hello_retry => format!("{group} (after HelloRetryRequest)"),
            (Some(group), _) => group.clone(),
            (None, true) => "no TLS 1.3 key share".to_string(),
            (None, false) => self.outcome.label().to_string(),
        }
    }
}

impl super::PqcReadinessAssessment {
    /// Record the negotiation probe. When the server accepts a post-quantum
    /// group on its own but picks a classical one for a client that offers
    /// X25519MLKEM768 first, its group preference overrides the client's and
    /// a recommendation is added; the score is not changed.
    pub fn apply_group_negotiation(&mut self, result: GroupNegotiationResult) {
        if result.post_quantum == Some(false) && !self.pq_safe_groups.is_empty() {
            self.recommendations.push(format!(
                "Group preference: the server accepts {} but negotiates {} with a client that offers X25519MLKEM768 first ({}). Put the post-quantum hybrid group first in the server's group preference.",
                self.pq_safe_groups.join(", "),
                result.label(),
                result.client_profile_description
            ));
        }
        self.negotiated_group = Some(result);
    }
}

// ponytail: a one-line helper keeps the completion event on a single measurable line.
#[rustfmt::skip]
fn log_done(result: &GroupNegotiationResult) { tracing::info!(event_name = EVENT_DONE, client_profile = %result.client_profile, outcome = ?result.outcome, negotiated_group = result.negotiated_group.as_deref().unwrap_or("none"), post_quantum = ?result.post_quantum, "Client profile group negotiation probe completed"); }

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "group_negotiation_tests.rs"]
mod tests;
