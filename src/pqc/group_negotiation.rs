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

use crate::protocols::groups::{X25519_MLKEM768, group_name, mlkem768_encapsulation_key};
use crate::protocols::pq_client_hello::{
    GroupPreferenceProbe, HelloProbeOutcome, KeyExchangeFlight, PqClientHelloTester,
};
use serde::{Deserialize, Serialize};

const X25519: u16 = 0x001d;
const EVENT_DONE: &str = "pqc.group_negotiation.completed";
const EVENT_MERGED: &str = "pqc.group_negotiation.merged";
const GROUP_PREFERENCE_RECOMMENDATION: &str = "Group preference: ";
/// The post-quantum group of the OpenSSL 3.5 default offer.
const OFFERED_PQ_GROUP: &str = "X25519MLKEM768";

/// Key shares as (group code point, key exchange bytes).
type KeyShares = Vec<(u16, Vec<u8>)>;

/// A client's key exchange group offer.
pub struct ClientGroupProfile {
    /// Stable identifier used in JSON.
    pub id: &'static str,
    pub description: &'static str,
    /// supported_groups, in the client's preference order.
    pub groups: &'static [u16],
    /// Key shares sent in the ClientHello.
    pub shares: fn() -> crate::Result<KeyShares>,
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
    shares: key_shares,
};

/// A client that lists x25519 before X25519MLKEM768 and sends only an x25519
/// key share. A server that still selects the hybrid group (with a
/// HelloRetryRequest) insists on post-quantum key exchange; one that answers
/// with x25519 follows the client's order.
pub const CLASSICAL_FIRST: ClientGroupProfile = ClientGroupProfile {
    id: "classical-first",
    description: "client listing x25519 before X25519MLKEM768 with an x25519 key share only",
    groups: &[X25519, X25519_MLKEM768],
    shares: x25519_share,
};

/// SecP256r1MLKEM768, X25519MLKEM768 and SecP384r1MLKEM1024.
const SECP256R1_MLKEM768: u16 = 0x11EB;
const SECP384R1_MLKEM1024: u16 = 0x11ED;

/// [`CLASSICAL_FIRST`] for a server that does not accept x25519: the
/// strongest classical group it does accept is listed before the hybrid that
/// pairs with it and the other hybrids, with a key share for that group only.
/// Pick one with [`classical_first_fallback`].
pub static CLASSICAL_FIRST_FALLBACKS: [ClientGroupProfile; 4] = [
    ClientGroupProfile {
        id: "classical-first-secp256r1",
        description: "client listing secp256r1 (P-256) before SecP256r1MLKEM768, X25519MLKEM768 and SecP384r1MLKEM1024 with a secp256r1 key share only",
        groups: &[
            0x0017,
            SECP256R1_MLKEM768,
            X25519_MLKEM768,
            SECP384R1_MLKEM1024,
        ],
        shares: p256_share,
    },
    ClientGroupProfile {
        id: "classical-first-secp384r1",
        description: "client listing secp384r1 (P-384) before SecP384r1MLKEM1024, SecP256r1MLKEM768 and X25519MLKEM768 with a secp384r1 key share only",
        groups: &[
            0x0018,
            SECP384R1_MLKEM1024,
            SECP256R1_MLKEM768,
            X25519_MLKEM768,
        ],
        shares: p384_share,
    },
    ClientGroupProfile {
        id: "classical-first-secp521r1",
        description: "client listing secp521r1 (P-521) before SecP384r1MLKEM1024, SecP256r1MLKEM768 and X25519MLKEM768 with a secp521r1 key share only",
        groups: &[
            0x0019,
            SECP384R1_MLKEM1024,
            SECP256R1_MLKEM768,
            X25519_MLKEM768,
        ],
        shares: p521_share,
    },
    ClientGroupProfile {
        id: "classical-first-x448",
        description: "client listing x448 before X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 with an x448 key share only",
        groups: &[
            0x001e,
            X25519_MLKEM768,
            SECP256R1_MLKEM768,
            SECP384R1_MLKEM1024,
        ],
        shares: x448_share,
    },
];

/// The fallback profile for the first of P-256, P-384, P-521 and x448 that
/// the server accepts (`accepted`: IANA code points measured by group
/// enumeration); `None` when it accepts none of them.
pub fn classical_first_fallback(accepted: &[u16]) -> Option<&'static ClientGroupProfile> {
    CLASSICAL_FIRST_FALLBACKS
        .iter()
        .find(|profile| accepted.contains(&profile.groups[0]))
}

impl ClientGroupProfile {
    /// The classical group listed first, e.g. `x25519`.
    pub fn classical_group(&self) -> &'static str {
        group_name(self.groups[0]).unwrap_or("the classical group")
    }

    /// The post-quantum groups listed after the classical one.
    pub fn hybrid_groups(&self) -> Vec<&'static str> {
        self.groups[1..]
            .iter()
            .filter_map(|&g| group_name(g))
            .collect()
    }
}

/// Where the negotiated group was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupSource {
    /// TLS 1.3 ServerHello key_share.
    KeyShare,
    /// TLS 1.3 HelloRetryRequest key_share (the group the server asks for).
    HelloRetryRequest,
    /// TLS 1.2 ServerKeyExchange: ECDHE named curve (RFC 8422 §5.4) or DHE
    /// prime (RFC 5246 §7.4.3; named `ffdheN` when it is an RFC 7919 prime).
    ServerKeyExchange,
}

/// The group a server negotiated with a client profile.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupNegotiationResult {
    /// Client profile identifier, e.g. `openssl-3.5-default`.
    pub client_profile: String,
    pub client_profile_description: String,
    pub outcome: HelloProbeOutcome,
    /// Group the server selected; `None` when none could be read (RSA key
    /// transport, alert, no reply). In a merged result, the group of the
    /// least post-quantum address.
    pub negotiated_group: Option<String>,
    /// The selected group is post-quantum (hybrid or pure ML-KEM); always
    /// `false` for TLS 1.2. In a merged result, `false` when any address
    /// negotiates a classical group.
    pub post_quantum: Option<bool>,
    /// The server answered with a HelloRetryRequest: it wants a group the
    /// client offered without a key share, costing an extra round trip.
    pub hello_retry: bool,
    pub detail: Option<String>,
    /// Message the group was read from.
    #[serde(default)]
    pub via: Option<GroupSource>,
    /// Address probed (`ip:port`); `None` in a merged result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Per-address results, sorted by address, when several addresses were
    /// probed; empty for one address.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<GroupNegotiationResult>,
    /// Addresses of a merged result that negotiate a classical group.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub classical_addresses: Vec<String>,
}

/// Run the negotiation probe for `profile` with `tester`'s target settings.
pub async fn negotiate(
    tester: &PqClientHelloTester,
    profile: &ClientGroupProfile,
) -> GroupNegotiationResult {
    negotiate_with_shares(tester, profile, profile.shares).await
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
    let result = GroupNegotiationResult {
        address: tester.address(),
        ..result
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

/// A single X25519 share.
fn x25519_share() -> crate::Result<KeyShares> {
    Ok(vec![(
        X25519,
        crate::protocols::handshake::x25519_public_key()?,
    )])
}

/// A single NIST curve share: the uncompressed point (RFC 8446 §4.2.8.2).
fn ec_share(group: u16, curve: openssl::nid::Nid) -> crate::Result<KeyShares> {
    use openssl::ec::{EcGroup, EcKey, PointConversionForm};
    let curve = EcGroup::from_curve_name(curve)?;
    let key = EcKey::generate(&curve)?;
    let mut ctx = openssl::bn::BigNumContext::new()?;
    let point = key
        .public_key()
        .to_bytes(&curve, PointConversionForm::UNCOMPRESSED, &mut ctx)?;
    Ok(vec![(group, point)])
}

fn p256_share() -> crate::Result<KeyShares> {
    ec_share(0x0017, openssl::nid::Nid::X9_62_PRIME256V1)
}

fn p384_share() -> crate::Result<KeyShares> {
    ec_share(0x0018, openssl::nid::Nid::SECP384R1)
}

fn p521_share() -> crate::Result<KeyShares> {
    ec_share(0x0019, openssl::nid::Nid::SECP521R1)
}

/// A single x448 share (RFC 7748 public key).
fn x448_share() -> crate::Result<KeyShares> {
    let key = openssl::pkey::PKey::generate_x448()?;
    Ok(vec![(0x001e, key.raw_public_key()?)])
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
        hello_retry: outcome == HelloProbeOutcome::HelloRetryRequest,
        ..GroupNegotiationResult::default()
    }
}

/// Group, source and detail of one probe.
type ReadGroup = (Option<String>, Option<GroupSource>, Option<String>);

fn from_probe(profile: &ClientGroupProfile, probe: GroupPreferenceProbe) -> GroupNegotiationResult {
    let hello = probe.hello;
    let (group, via, detail) = match (hello.selected_group, probe.tls12_key_exchange) {
        (Some(group), _) => {
            let via = if hello.outcome == HelloProbeOutcome::HelloRetryRequest {
                GroupSource::HelloRetryRequest
            } else {
                GroupSource::KeyShare
            };
            (Some(group), Some(via), hello.detail)
        }
        (None, Some(flight)) => tls12_group(flight),
        (None, None) => (
            None,
            None,
            hello
                .detail
                .or(hello.alert.map(|alert| format!("alert: {alert}"))),
        ),
    };
    GroupNegotiationResult {
        post_quantum: match via {
            Some(GroupSource::ServerKeyExchange) => Some(false),
            _ => group.as_deref().map(is_post_quantum),
        },
        negotiated_group: group,
        via,
        detail,
        ..base(profile, hello.outcome)
    }
}

/// The group of a TLS 1.2 flight read after the ServerHello.
fn tls12_group(flight: KeyExchangeFlight) -> ReadGroup {
    use crate::protocols::signatures::server_flight::{
        Tls12KeyExchangeGroup as G, key_exchange_group,
    };
    let parsed = match flight {
        KeyExchangeFlight::KeyExchange { ecdhe, body } => key_exchange_group(&body, ecdhe),
        KeyExchangeFlight::NoKeyExchange => {
            return (None, None, Some("TLS 1.2 RSA key transport: no ephemeral key exchange group (no forward secrecy)".to_string()));
        }
        KeyExchangeFlight::Alert(_) | KeyExchangeFlight::Undetermined => {
            return (None, None, Some("TLS 1.2 ServerHello, but the flight ended before a ServerKeyExchange could be read".to_string()));
        }
    };
    let group = match parsed {
        Some(G::NamedCurve(curve)) => {
            group_name(curve).map_or_else(|| format!("0x{curve:04x}"), str::to_string)
        }
        Some(G::ExplicitCurve) => "explicit ECDHE curve parameters".to_string(),
        Some(G::FiniteField {
            bits,
            rfc7919: true,
        }) => format!("ffdhe{bits}"),
        Some(G::FiniteField {
            bits,
            rfc7919: false,
        }) => format!("DHE p={bits} bits"),
        None => {
            return (
                None,
                None,
                Some("TLS 1.2 ServerKeyExchange is truncated".to_string()),
            );
        }
    };
    (Some(group), Some(GroupSource::ServerKeyExchange), Some("TLS 1.2: group read from the ServerKeyExchange; TLS 1.2 has no post-quantum key exchange".to_string()))
}

/// Hybrid (X25519MLKEM768, SecP256r1MLKEM768, X25519Kyber768Draft00...) and
/// pure ML-KEM group names.
fn is_post_quantum(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("mlkem") || name.contains("kyber")
}

/// Merge order: classical first, then unknown, then post-quantum.
fn rank(result: &GroupNegotiationResult) -> u8 {
    match result.post_quantum {
        Some(false) => 0,
        None => 1,
        Some(true) => 2,
    }
}

impl GroupNegotiationResult {
    /// Short label such as `X25519MLKEM768`, `secp256r1 (P-256) (TLS 1.2
    /// ServerKeyExchange)` or `no ephemeral group`; a merged result adds how
    /// many addresses share the group, e.g. `x25519 (1 of 2 addresses)`.
    pub fn label(&self) -> String {
        let own = match (&self.negotiated_group, self.outcome.accepted()) {
            (Some(group), _) if self.hello_retry => format!("{group} (after HelloRetryRequest)"),
            (Some(group), _) if self.via == Some(GroupSource::ServerKeyExchange) => {
                format!("{group} (TLS 1.2 ServerKeyExchange)")
            }
            (Some(group), _) => group.clone(),
            (None, true) => "no ephemeral group".to_string(),
            (None, false) => self.outcome.label().to_string(),
        };
        if self.addresses.is_empty() {
            return own;
        }
        let same = self
            .addresses
            .iter()
            .filter(|entry| entry.negotiated_group == self.negotiated_group)
            .count();
        format!("{own} ({same} of {} addresses)", self.addresses.len())
    }

    /// The probed address, or a placeholder when none was resolved.
    pub fn address_label(&self) -> &str {
        self.address.as_deref().unwrap_or("unresolved address")
    }

    /// Combine per-address results conservatively: the merged group is that
    /// of the first address (in address order) that negotiates a classical
    /// group, else one whose group is unknown, else a post-quantum one, and
    /// every classical address is listed. Merged inputs are flattened and a
    /// duplicated address is kept once. `None` without input; a single
    /// address is returned unchanged.
    pub fn merge<'a>(results: impl IntoIterator<Item = &'a Self>) -> Option<Self> {
        Self::merge_results(results.into_iter().collect())
    }

    /// Non-generic body of [`Self::merge`], so every caller shares one
    /// instantiation.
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
            let address = entry.address.as_deref();
            let parsed = address.and_then(|a| a.parse::<std::net::SocketAddr>().ok());
            (parsed, address.map(str::to_string), rank(entry))
        });
        entries.dedup_by(|later, kept| later.address == kept.address);
        if entries.len() < 2 {
            return entries.pop();
        }
        let representative = entries.iter().min_by_key(|entry| rank(entry))?.clone();
        let per_address: Vec<String> = entries
            .iter()
            .map(|entry| format!("{} {}", entry.address_label(), entry.label()))
            .collect();
        let mut detail = format!(
            "{} addresses probed: {}",
            entries.len(),
            per_address.join("; ")
        );
        if let Some(own) = &representative.detail {
            detail.push_str(&format!(". {}: {own}", representative.address_label()));
        }
        let classical_addresses: Vec<String> = entries
            .iter()
            .filter(|entry| entry.post_quantum == Some(false))
            .map(|entry| entry.address_label().to_string())
            .collect();
        log_merged(&representative, entries.len(), classical_addresses.len());
        Some(Self {
            detail: Some(detail),
            address: None,
            addresses: entries,
            classical_addresses,
            ..representative
        })
    }
}

impl super::PqcReadinessAssessment {
    /// Record the negotiation probe. When the server accepts a post-quantum
    /// group on its own but picks a classical one for a client that offers
    /// X25519MLKEM768 first, its group preference overrides the client's and
    /// a recommendation is added; the score is not changed. Recording a new
    /// result (e.g. the multi-IP merge) replaces the earlier recommendation.
    pub fn apply_group_negotiation(&mut self, result: GroupNegotiationResult) {
        self.recommendations
            .retain(|recommendation| !recommendation.starts_with(GROUP_PREFERENCE_RECOMMENDATION));
        // Only a group the client offered (X25519MLKEM768) shows the server
        // overriding the client; one that accepts just another post-quantum
        // group (SecP256r1MLKEM768, the Kyber draft) cannot pick it here.
        let accepts_offered = self.pq_safe_groups.iter().any(|g| g == OFFERED_PQ_GROUP);
        if result.post_quantum == Some(false) && accepts_offered {
            let addresses = if result.classical_addresses.is_empty() {
                String::new()
            } else {
                format!(" on {}", result.classical_addresses.join(", "))
            };
            self.recommendations.push(format!(
                "{GROUP_PREFERENCE_RECOMMENDATION}the server accepts {} but negotiates {}{addresses} with a client that offers X25519MLKEM768 first ({}). Put the post-quantum hybrid group first in the server's group preference.",
                self.pq_safe_groups.join(", "),
                result.label(),
                result.client_profile_description
            ));
        }
        self.negotiated_group = Some(result);
    }
}

// ponytail: a one-line helper keeps the merge event on a single measurable line.
#[rustfmt::skip]
fn log_merged(result: &GroupNegotiationResult, addresses: usize, classical: usize) { tracing::info!(event_name = EVENT_MERGED, negotiated_group = result.negotiated_group.as_deref().unwrap_or("none"), post_quantum = ?result.post_quantum, addresses, classical_addresses = classical, "Client profile group negotiation merged across addresses"); }

// ponytail: a one-line helper keeps the completion event on a single measurable line.
#[rustfmt::skip]
fn log_done(result: &GroupNegotiationResult) { tracing::info!(event_name = EVENT_DONE, client_profile = %result.client_profile, outcome = ?result.outcome, via = ?result.via, negotiated_group = result.negotiated_group.as_deref().unwrap_or("none"), post_quantum = ?result.post_quantum, "Client profile group negotiation probe completed"); }

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "group_negotiation_tests.rs"]
mod tests;
