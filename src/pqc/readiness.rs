// PQC Readiness Assessment and Scoring

use super::chain_size::MlDsaChainProjection;
use crate::certificates::parser::CertificateChain;
use crate::protocols::groups::GroupEnumerationResult;
use crate::protocols::pq_client_hello::{
    ClientHelloToleranceVerdict, PqClientHelloToleranceResult,
};
use crate::protocols::{Protocol, ProtocolTestResult};
use serde::{Deserialize, Serialize};

const KYBER_DRAFT: &str = "X25519Kyber768Draft00";
const DEPLOY_MLKEM_RECOMMENDATION: &str =
    "Deploy X25519MLKEM768 as a preferred key share in TLS 1.3 (IANA 0x11EC).";
const KYBER_DRAFT_RECOMMENDATION: &str = "Disable X25519Kyber768Draft00 (0x6399): it is the pre-standard Kyber hybrid that browsers removed in 2024-2025; X25519MLKEM768 replaces it.";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PqcLevel {
    None,
    Partial,
    Hybrid,
    Full,
}

impl PqcLevel {
    pub fn from_score(score: u8) -> Self {
        match score {
            0..=24 => PqcLevel::None,
            25..=59 => PqcLevel::Partial,
            60..=79 => PqcLevel::Hybrid,
            _ => PqcLevel::Full,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            PqcLevel::None => "None",
            PqcLevel::Partial => "Partial",
            PqcLevel::Hybrid => "Hybrid",
            PqcLevel::Full => "Full",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcReadinessAssessment {
    pub score: u8,
    pub level: PqcLevel,
    pub pq_safe_groups: Vec<String>,
    /// True if zero PQC-safe groups were negotiated
    pub quantum_vulnerable_only: bool,
    /// True when at least one quantum-vulnerable key exchange group remains negotiable —
    /// traffic on that path can be harvested now and decrypted retroactively once a
    /// large-scale quantum computer exists, even if PQC-safe groups are also offered
    /// (downgrade attacks).
    pub hndl_risk: bool,
    pub recommendations: Vec<String>,
    /// Projected size of the served certificate chain and CertificateVerify
    /// signature if every classical key/signature were replaced by ML-DSA.
    #[serde(default)]
    pub chain_size_projection: Option<MlDsaChainProjection>,
    /// DNSSEC posture of the scanned zone; filled by the PQC readiness phase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnssec: Option<super::dnssec::DnssecAssessment>,
    /// Large post-quantum ClientHello size/fragmentation tolerance; filled by
    /// the PQC readiness phase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_hello_tolerance: Option<PqClientHelloToleranceResult>,
    /// Group the server negotiates with a modern client's group offer
    /// (OpenSSL 3.5 defaults); filled by the PQC readiness phase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negotiated_group: Option<super::group_negotiation::GroupNegotiationResult>,
    /// Whether the server still selects X25519MLKEM768 for a client that
    /// lists x25519 first; filled by the PQC readiness phase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_group_preference: Option<super::server_group_preference::ServerGroupPreference>,
    /// Prioritised migration plan derived from the whole scan result;
    /// attached when the scan is finalised.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration_roadmap: Option<super::roadmap::MigrationRoadmap>,
}

/// HNDL finding when a post-quantum group is offered next to classical ones
/// and the server's group preference is unknown or not post-quantum.
pub(super) const HNDL_HYBRID_RECOMMENDATION: &str = "HNDL risk: a post-quantum group is offered but classical groups remain negotiable, so clients without post-quantum support (and any client the server steers to a classical group) still use quantum-vulnerable key exchange. Prefer the post-quantum hybrid group in the server's group order.";
/// The same finding once the server is measured to insist on the hybrid group
/// (it is already preferred), so only non-PQ clients remain exposed.
pub(super) const HNDL_HYBRID_INSISTS_RECOMMENDATION: &str = "HNDL risk: the server already prefers the post-quantum hybrid group, also when the client lists a classical group first, but classical groups remain negotiable, so clients without post-quantum support still use quantum-vulnerable key exchange. The remaining exposure is those clients only; it ends when they gain post-quantum support or classical groups are disabled (which locks them out).";

/// Group enumeration ran but no probe was conclusive, so key exchange PQC
/// readiness is unknown.
const GROUPS_UNMEASURED_RECOMMENDATION: &str = "Key exchange groups could not be measured (no group probe completed a conclusive handshake), so post-quantum key exchange support is unknown; rescan when the server is reachable.";

/// Points deducted when a post-quantum-sized ClientHello is refused: browsers
/// that send X25519MLKEM768 by default cannot connect at all, so whatever PQC
/// groups the server enumerates are unusable in practice.
pub const CLIENT_HELLO_INTOLERANCE_PENALTY: u8 = 20;

/// Recommendation prefixes of the two ClientHello tolerance findings.
const INTOLERANCE_RECOMMENDATION: &str = "Large ClientHello intolerance: ";
const FRAGMENTATION_RECOMMENDATION: &str = "ClientHello fragmentation intolerance: ";

impl PqcReadinessAssessment {
    /// Record the large-ClientHello probe. A single-record intolerance costs
    /// [`CLIENT_HELLO_INTOLERANCE_PENALTY`] points (the level is recomputed);
    /// fragmentation-only intolerance adds a recommendation without a penalty,
    /// because mainstream clients send the ClientHello in one record. Tolerant
    /// and inconclusive results never change the score.
    ///
    /// A result recorded earlier (a multi-IP scan replaces one address's result
    /// with the merge of all addresses) is replaced together with its
    /// recommendation, and the penalty is applied at most once. A merge is
    /// conservative, so it never turns an intolerant result into a better one
    /// and the penalty is never refunded.
    pub fn apply_client_hello_tolerance(&mut self, result: PqClientHelloToleranceResult) {
        let penalized = self
            .client_hello_tolerance
            .as_ref()
            .is_some_and(|previous| previous.verdict == ClientHelloToleranceVerdict::Intolerant);
        self.recommendations.retain(|recommendation| {
            !recommendation.starts_with(INTOLERANCE_RECOMMENDATION)
                && !recommendation.starts_with(FRAGMENTATION_RECOMMENDATION)
        });
        match result.verdict {
            ClientHelloToleranceVerdict::Intolerant => {
                if !penalized {
                    self.score = self.score.saturating_sub(CLIENT_HELLO_INTOLERANCE_PENALTY);
                    self.level = PqcLevel::from_score(self.score);
                }
                self.recommendations.push(format!("{INTOLERANCE_RECOMMENDATION}{} Fix or replace the server, load balancer or middlebox that drops ClientHellos larger than one TCP segment (see tldr.fail).", result.details));
            }
            ClientHelloToleranceVerdict::FragmentationIntolerant => {
                self.recommendations.push(format!("{FRAGMENTATION_RECOMMENDATION}{} Make the TLS stack reassemble handshake messages split across records.", result.details));
            }
            ClientHelloToleranceVerdict::Tolerant | ClientHelloToleranceVerdict::Inconclusive => {}
        }
        self.client_hello_tolerance = Some(result);
    }
}

/// Recommendation when TLS 1.3 support was not measured conclusively.
const TLS13_UNMEASURED_RECOMMENDATION: &str = "TLS 1.3 support could not be measured (the probe was inconclusive or not run); confirm it, since post-quantum hybrid key exchange requires TLS 1.3.";

pub struct PqcReadinessScorer;

impl PqcReadinessScorer {
    pub fn assess(
        groups: Option<&GroupEnumerationResult>,
        cert_chain: Option<&CertificateChain>,
        protocols: &[ProtocolTestResult],
    ) -> PqcReadinessAssessment {
        let mut score: u8 = 0;
        let mut pq_safe_groups = Vec::new();
        let mut recommendations = Vec::new();
        let mut vulnerable_supported: usize = 0;

        // --- Key exchange group check ---
        // An enumeration where no probe gave a conclusive answer (every
        // handshake failed in transport) measured nothing: its groups are all
        // "unsupported" only because none could be tested.
        let measured_groups = groups.filter(|g| g.measured);
        if let Some(g) = measured_groups {
            let supported_total = g.groups.iter().filter(|grp| grp.supported).count();
            let pq_supported: Vec<_> = g
                .groups
                .iter()
                .filter(|grp| grp.supported && !grp.quantum_vulnerable)
                .collect();
            vulnerable_supported = g
                .groups
                .iter()
                .filter(|grp| grp.supported && grp.quantum_vulnerable)
                .count();

            for grp in &pq_supported {
                pq_safe_groups.push(grp.name.clone());
            }
            let draft_supported = pq_supported.iter().any(|grp| grp.name == KYBER_DRAFT);
            if draft_supported {
                recommendations.push(KYBER_DRAFT_RECOMMENDATION.to_string());
            }
            if draft_supported && pq_supported.len() == 1 {
                recommendations.push(DEPLOY_MLKEM_RECOMMENDATION.to_string());
            }

            if !pq_supported.is_empty() {
                score = score.saturating_add(30);
                // Bonus: PQC-safe groups are at least half of the supported set
                // (parity-or-better counts, since mid-migration deployments typically
                // advertise equal numbers of classical and PQC groups).
                if supported_total > 0 && pq_supported.len() * 2 >= supported_total {
                    score = score.saturating_add(20);
                }
            } else {
                recommendations.push(DEPLOY_MLKEM_RECOMMENDATION.to_string());
            }
        } else if groups.is_some() {
            recommendations.push(GROUPS_UNMEASURED_RECOMMENDATION.to_string());
        } else {
            recommendations.push(
                "Run with --show-groups to assess key exchange group PQC readiness.".to_string(),
            );
        }

        // --- Certificate check ---
        // The server authenticates with its leaf key (CertificateVerify), and
        // a client trusts that key through every signature on the chain, so
        // both must be post-quantum.
        let leaf_key_pqc = cert_chain
            .and_then(|c| c.leaf())
            .is_some_and(|leaf| is_pqc_sig(&leaf.public_key_algorithm));
        match cert_chain.and_then(classical_chain_signature) {
            None if leaf_key_pqc => score = score.saturating_add(30),
            Some((position, algorithm)) if leaf_key_pqc => recommendations.push(format!(
                "The certificate key is post-quantum, but {position} is signed with {algorithm}: a quantum attacker who forges that signature can impersonate the server. Use a chain signed with ML-DSA or SLH-DSA."
            )),
            _ => recommendations.push(
                "Migrate to a hybrid/PQC certificate (ML-DSA, Falcon) when your CA supports it."
                    .to_string(),
            ),
        }

        // --- TLS 1.3 exclusive bonus ---
        let has_tls13 = protocols
            .iter()
            .any(|p| p.protocol == Protocol::TLS13 && p.supported);
        let has_legacy = protocols.iter().any(|p| {
            matches!(
                p.protocol,
                Protocol::SSLv2
                    | Protocol::SSLv3
                    | Protocol::TLS10
                    | Protocol::TLS11
                    | Protocol::TLS12
            ) && p.supported
        });

        if has_tls13 && !has_legacy {
            score = score.saturating_add(20);
        } else if has_tls13 {
            recommendations.push(
                "Disable TLS 1.2 and earlier; TLS 1.3-only strengthens PQC posture.".to_string(),
            );
        } else if protocols
            .iter()
            .any(|p| p.protocol == Protocol::TLS13 && !p.inconclusive)
        {
            recommendations.push(
                "Enable TLS 1.3 support — required for PQC hybrid key exchange groups.".to_string(),
            );
        } else {
            // An inconclusive (timeout, rate limit) or untested TLS 1.3 probe
            // does not show the protocol is missing.
            recommendations.push(TLS13_UNMEASURED_RECOMMENDATION.to_string());
        }

        // Only claim a verdict about key-exchange PQC when groups were actually
        // enumerated. Without group data (e.g. --no-groups), an empty
        // pq_safe_groups means "not measured", NOT "no PQC offered" — asserting
        // quantum_vulnerable_only/HNDL there is a false alarm that also
        // contradicts the "run --show-groups" recommendation emitted above.
        // The same holds for an enumeration that measured nothing.
        let groups_assessed = measured_groups.is_some();
        let quantum_vulnerable_only = groups_assessed && pq_safe_groups.is_empty();
        // HNDL risk exists whenever any classical group is still negotiable — even in
        // hybrid deployments, clients without PQ support still negotiate a classical group.
        let hndl_risk = groups_assessed && (quantum_vulnerable_only || vulnerable_supported > 0);
        if quantum_vulnerable_only {
            recommendations.push(
                "HNDL risk: no post-quantum key exchange is offered, so intercepted traffic can be decrypted retroactively once a quantum computer exists. Deploy X25519MLKEM768 immediately.".to_string(),
            );
        } else if hndl_risk {
            // A PQC-safe group is already offered, but classical groups remain
            // negotiable, so clients without PQ support still use a classical one.
            // (TLS 1.3 binds the ClientHello into the handshake signature, so an
            // attacker cannot strip the hybrid share from a PQ-capable client.)
            recommendations.push(HNDL_HYBRID_RECOMMENDATION.to_string());
        }
        let chain_size_projection = cert_chain.and_then(MlDsaChainProjection::from_chain);
        if let (Some(projection), Some(chain)) = (&chain_size_projection, cert_chain) {
            recommendations.extend(projection.recommendations(chain));
        }
        let level = PqcLevel::from_score(score);

        PqcReadinessAssessment {
            score,
            level,
            pq_safe_groups,
            quantum_vulnerable_only,
            hndl_risk,
            recommendations,
            chain_size_projection,
            dnssec: None,
            client_hello_tolerance: None,
            negotiated_group: None,
            server_group_preference: None,
            migration_roadmap: None,
        }
    }
}

/// The first certificate of the served chain whose signature a client
/// verifies and that is signed with a classical algorithm, as its position
/// ("the leaf certificate", "certificate 2 of the served chain") and the
/// algorithm.
/// A self-signed CA certificate is skipped: clients never verify a root's
/// own signature.
fn classical_chain_signature(chain: &CertificateChain) -> Option<(String, String)> {
    chain
        .certificates
        .iter()
        .enumerate()
        .filter(|(_, cert)| !(cert.is_ca && cert.subject == cert.issuer))
        .find(|(_, cert)| !is_pqc_sig(&cert.signature_algorithm))
        .map(|(index, cert)| {
            let position = match index {
                0 => "the leaf certificate".to_string(),
                n => format!("certificate {} of the served chain", n + 1),
            };
            (position, cert.signature_algorithm.clone())
        })
}

fn is_pqc_sig(sig_alg: &str) -> bool {
    let lower = sig_alg.to_lowercase();
    super::chain_size::is_pqc_signature_oid(sig_alg)
        || has_alg_component(&lower, "dilithium")
        || has_alg_component(&lower, "falcon")
        || has_alg_component(&lower, "sphincs")
        || has_alg_component(&lower, "ml-dsa")
        || has_alg_component(&lower, "mldsa")
        || has_alg_component(&lower, "slh-dsa")
}

fn has_alg_component(value: &str, component: &str) -> bool {
    value.match_indices(component).any(|(idx, _)| {
        let before = value[..idx].bytes().next_back();
        let after = value[idx + component.len()..].bytes().next();
        before.is_none_or(|byte| !byte.is_ascii_alphabetic())
            && after.is_none_or(|byte| !byte.is_ascii_alphabetic())
    })
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificates::parser::CertificateInfo;
    use crate::protocols::groups::{GroupEnumerationResult, GroupType, KeyExchangeGroup};

    fn kx_group(name: &str, quantum_vulnerable: bool, supported: bool) -> KeyExchangeGroup {
        KeyExchangeGroup {
            name: name.to_string(),
            iana_value: 0,
            group_type: if quantum_vulnerable {
                GroupType::EllipticCurve
            } else {
                GroupType::PostQuantum
            },
            bits: 256,
            supported,
            quantum_vulnerable,
        }
    }

    fn groups(gs: Vec<KeyExchangeGroup>) -> GroupEnumerationResult {
        GroupEnumerationResult {
            groups: gs,
            measured: true,
            details: String::new(),
        }
    }

    fn proto_result(protocol: Protocol, supported: bool) -> ProtocolTestResult {
        ProtocolTestResult {
            protocol,
            supported,
            inconclusive: false,
            preferred: false,
            ciphers_count: 0,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        }
    }

    fn pqc_certificate_chain() -> CertificateChain {
        CertificateChain {
            certificates: vec![crate::certificates::parser::CertificateInfo {
                signature_algorithm: "ML-DSA-65".to_string(),
                public_key_algorithm: "ML-DSA-65".to_string(),
                ..Default::default()
            }],
            chain_length: 1,
            chain_size_bytes: 0,
        }
    }

    #[test]
    fn test_pqc_level_none_when_no_data() {
        let assessment = PqcReadinessScorer::assess(None, None, &[]);
        assert_eq!(assessment.level, PqcLevel::None);
        assert_eq!(assessment.score, 0);
    }

    #[test]
    fn unmeasured_group_enumeration_does_not_assert_hndl_or_quantum_vulnerable() {
        // Every group probe failed in transport: nothing is "supported", but
        // nothing was measured either.
        let unmeasured = GroupEnumerationResult {
            measured: false,
            ..groups(vec![
                kx_group("x25519", true, false),
                kx_group("X25519MLKEM768", false, false),
            ])
        };
        let assessment = PqcReadinessScorer::assess(Some(&unmeasured), None, &[]);
        assert!(!assessment.quantum_vulnerable_only);
        assert!(!assessment.hndl_risk);
        assert!(
            !assessment
                .recommendations
                .iter()
                .any(|r| r.contains("HNDL") || r.starts_with("Deploy X25519MLKEM768")),
            "{:?}",
            assessment.recommendations
        );
        assert!(
            assessment
                .recommendations
                .contains(&GROUPS_UNMEASURED_RECOMMENDATION.to_string())
        );
    }

    #[test]
    fn test_no_group_data_does_not_assert_hndl_or_quantum_vulnerable() {
        // Groups not enumerated (e.g. --no-groups): we cannot claim the host
        // lacks PQC key exchange, so no definitive HNDL alarm — just the
        // honest "run --show-groups" advice.
        let assessment = PqcReadinessScorer::assess(None, None, &[]);
        assert!(
            !assessment.quantum_vulnerable_only,
            "unmeasured groups must not be reported as quantum-vulnerable-only"
        );
        assert!(
            !assessment.hndl_risk,
            "HNDL risk must not be asserted without group data"
        );
        assert!(
            !assessment
                .recommendations
                .iter()
                .any(|r| r.contains("HNDL")),
            "no HNDL claim should be made when groups were not assessed"
        );
        assert!(
            assessment
                .recommendations
                .iter()
                .any(|r| r.contains("--show-groups")),
            "should advise running group enumeration"
        );
    }

    #[test]
    fn test_hndl_risk_true_when_only_classical_groups_offered() {
        // Groups WERE enumerated and only classical (quantum-vulnerable) groups
        // are supported → quantum-vulnerable-only and HNDL risk are real.
        let g = groups(vec![
            kx_group("X25519", true, true),
            kx_group("secp256r1", true, true),
        ]);
        let assessment = PqcReadinessScorer::assess(Some(&g), None, &[]);
        assert!(assessment.quantum_vulnerable_only);
        assert!(assessment.hndl_risk);
        assert!(
            assessment
                .recommendations
                .iter()
                .any(|r| r.contains("HNDL") && r.contains("Deploy X25519MLKEM768 immediately"))
        );
    }

    #[test]
    fn test_hndl_risk_true_in_hybrid_config() {
        // Server offers BOTH a classical group AND a PQC-safe group:
        // non-PQ clients still negotiate a classical group, so HNDL risk remains.
        let g = groups(vec![
            kx_group("X25519", true, true),
            kx_group("X25519MLKEM768", false, true),
        ]);
        let assessment = PqcReadinessScorer::assess(Some(&g), None, &[]);
        assert!(!assessment.quantum_vulnerable_only);
        assert!(
            assessment.hndl_risk,
            "hybrid deployment must still be flagged HNDL-at-risk for non-PQ clients"
        );
        // The PQC group is already offered, so the advice must NOT tell the
        // operator to deploy it; it must address the remaining classical path.
        assert!(
            assessment.recommendations.iter().any(|r| r.contains("HNDL")
                && r.contains("clients without post-quantum support")
                && !r.contains("Deploy X25519MLKEM768 immediately")),
            "hybrid config must address non-PQ clients, not recommend deploying an already-offered group"
        );
    }

    #[test]
    fn test_hndl_risk_false_when_all_supported_are_pqc() {
        // No classical group is negotiable → no downgrade target → no HNDL risk.
        let g = groups(vec![
            kx_group("X25519", true, false),
            kx_group("X25519MLKEM768", false, true),
        ]);
        let assessment = PqcReadinessScorer::assess(Some(&g), None, &[]);
        assert!(!assessment.hndl_risk);
    }

    #[test]
    fn test_majority_bonus_fires_on_equal_split() {
        // 2 classical + 2 PQC supported → parity counts; +20 bonus expected.
        let g = groups(vec![
            kx_group("X25519", true, true),
            kx_group("secp256r1", true, true),
            kx_group("X25519MLKEM768", false, true),
            kx_group("X25519Kyber768Draft00", false, true),
        ]);
        let assessment = PqcReadinessScorer::assess(Some(&g), None, &[]);
        // 30 (PQ present) + 20 (majority bonus) = 50, no cert, no TLS13
        assert_eq!(
            assessment.score, 50,
            "equal-split should earn majority bonus"
        );
    }

    #[test]
    fn test_pqc_level_partial_at_score_50() {
        // 30 (PQ group, minority of 3 supported) + 20 (TLS 1.3 exclusive) = 50
        // → Partial (no PQ cert and PQ is <50% of supported groups).
        let g = groups(vec![
            kx_group("secp256r1", true, true),
            kx_group("secp384r1", true, true),
            kx_group("X25519MLKEM768", false, true),
        ]);
        let protocols = vec![proto_result(Protocol::TLS13, true)];
        let assessment = PqcReadinessScorer::assess(Some(&g), None, &protocols);
        assert_eq!(assessment.score, 50);
        assert_eq!(
            assessment.level,
            PqcLevel::Partial,
            "score 50 without PQ certificate is Partial, not Hybrid"
        );
    }

    #[test]
    fn test_pqc_level_hybrid_requires_kex_plus_cert() {
        // 30 (PQ group) + 20 (majority bonus with sole PQ group supported) +
        // TLS 1.3 not exclusive → 50. Add cert to reach 80 → Full.
        // To hit Hybrid, craft: PQ group (30) + PQ cert (30) = 60 with no bonus
        // (need at least one classical supported to keep ratio under half).
        let g = groups(vec![
            kx_group("secp256r1", true, true),
            kx_group("secp384r1", true, true),
            kx_group("X25519MLKEM768", false, true),
        ]);
        // 1 of 3 is PQ → no majority bonus. Score = 30 only.
        let assessment = PqcReadinessScorer::assess(Some(&g), None, &[]);
        assert_eq!(assessment.score, 30);
        assert_eq!(assessment.level, PqcLevel::Partial);
    }

    /// Regression: an inconclusive TLS 1.3 probe (timeout, rate limit) was
    /// reported as "Enable TLS 1.3 support".
    #[test]
    fn inconclusive_tls13_probe_is_not_reported_as_missing_tls13() {
        let inconclusive = ProtocolTestResult {
            inconclusive: true,
            ..proto_result(Protocol::TLS13, false)
        };
        for protocols in [vec![inconclusive], Vec::new()] {
            let assessment = PqcReadinessScorer::assess(None, None, &protocols);
            assert!(
                assessment
                    .recommendations
                    .contains(&TLS13_UNMEASURED_RECOMMENDATION.to_string())
            );
            assert!(
                !assessment
                    .recommendations
                    .iter()
                    .any(|r| r.starts_with("Enable TLS 1.3"))
            );
        }
        let refused =
            PqcReadinessScorer::assess(None, None, &[proto_result(Protocol::TLS13, false)]);
        assert!(
            refused
                .recommendations
                .iter()
                .any(|r| r.starts_with("Enable TLS 1.3"))
        );
    }

    #[test]
    fn test_pqc_level_labels() {
        assert_eq!(PqcLevel::None.label(), "None");
        assert_eq!(PqcLevel::Partial.label(), "Partial");
        assert_eq!(PqcLevel::Hybrid.label(), "Hybrid");
        assert_eq!(PqcLevel::Full.label(), "Full");
    }

    #[test]
    fn test_pqc_certificate_and_tls13_only_reach_full_readiness() {
        let groups = groups(vec![kx_group("X25519MLKEM768", false, true)]);
        let certificate = pqc_certificate_chain();
        let protocols = vec![proto_result(Protocol::TLS13, true)];

        let assessment = PqcReadinessScorer::assess(Some(&groups), Some(&certificate), &protocols);

        assert_eq!(assessment.score, 100);
        assert_eq!(assessment.level, PqcLevel::Full);
    }

    #[test]
    fn test_pqc_readiness_with_legacy_tls_is_hybrid_and_warns() {
        let groups = groups(vec![
            kx_group("X25519", true, true),
            kx_group("secp256r1", true, true),
            kx_group("X25519MLKEM768", false, true),
        ]);
        let certificate = pqc_certificate_chain();
        let protocols = vec![
            proto_result(Protocol::TLS13, true),
            proto_result(Protocol::TLS12, true),
        ];

        let assessment = PqcReadinessScorer::assess(Some(&groups), Some(&certificate), &protocols);

        assert_eq!(assessment.score, 60);
        assert_eq!(assessment.level, PqcLevel::Hybrid);
        assert!(
            assessment
                .recommendations
                .iter()
                .any(|recommendation| { recommendation.contains("Disable TLS 1.2 and earlier") })
        );
    }

    #[test]
    fn test_is_pqc_sig_detects_pqc_algorithms() {
        assert!(is_pqc_sig("dilithium3"));
        assert!(is_pqc_sig("Falcon-512"));
        assert!(is_pqc_sig("ML-DSA-65"));
        // Names the certificate parser reports for FIPS 204/205 OIDs.
        assert!(is_pqc_sig("HASH-ML-DSA-87-WITH-SHA512"));
        assert!(is_pqc_sig("SLH-DSA-SHAKE-256f"));
        assert!(is_pqc_sig("SLH-DSA-SHA2-128s-WITH-SHA256"));
        assert!(!is_pqc_sig("sha256WithRSAEncryption"));
        assert!(!is_pqc_sig("ecdsa-with-SHA256"));
        assert!(!is_pqc_sig("notfalcon"));
        assert!(!is_pqc_sig("predilithium3"));
    }

    /// A real ML-DSA-65 leaf, as the certificate parser reports it, counts
    /// as a post-quantum certificate.
    #[test]
    fn parsed_mldsa_leaf_counts_as_pqc_certificate() {
        let leaf = crate::certificates::parser::CertificateParser::parse_certificate(
            include_bytes!("../certificates/parser/testdata/mldsa65-leaf.der"),
        )
        .unwrap();
        let chain = CertificateChain {
            certificates: vec![leaf],
            chain_length: 1,
            chain_size_bytes: 0,
        };
        let assessment = PqcReadinessScorer::assess(None, Some(&chain), &[]);
        assert_eq!(assessment.score, 30);
        assert!(
            !assessment
                .recommendations
                .iter()
                .any(|r| r.contains("Migrate to a hybrid/PQC certificate"))
        );
        assert!(is_pqc_sig("MLDSA65-ECDSA-P256-SHA512"));
    }

    #[test]
    fn pqc_signature_oids_count_as_pqc_certificates() {
        // Stored or third-party results may still carry the numeric OIDs
        // (an ML-DSA-65 leaf as 2.16.840.1.101.3.4.3.18).
        for oid in [
            "2.16.840.1.101.3.4.3.17",
            "2.16.840.1.101.3.4.3.18",
            "2.16.840.1.101.3.4.3.19",
            "2.16.840.1.101.3.4.3.20",
            "2.16.840.1.101.3.4.3.46",
            "1.3.6.1.5.5.7.6.41",
            "2.16.840.1.114027.80.8.1.6",
        ] {
            assert!(is_pqc_sig(oid), "{oid}");
        }
        // Classical algorithms in the same NIST arc (DSA/ECDSA/RSA with SHA-2/SHA-3).
        for oid in [
            "2.16.840.1.101.3.4.3.2",
            "2.16.840.1.101.3.4.3.10",
            "2.16.840.1.101.3.4.3.16",
            "2.16.840.1.101.3.4.3.47",
            "2.16.840.1.101.3.4.3.x",
        ] {
            assert!(!is_pqc_sig(oid), "{oid}");
        }
        let chain = CertificateChain {
            certificates: vec![crate::certificates::parser::CertificateInfo {
                signature_algorithm: "2.16.840.1.101.3.4.3.18".to_string(),
                public_key_algorithm: "2.16.840.1.101.3.4.3.18".to_string(),
                ..Default::default()
            }],
            chain_length: 1,
            chain_size_bytes: 0,
        };
        let assessment = PqcReadinessScorer::assess(None, Some(&chain), &[]);
        assert_eq!(assessment.score, 30);
        assert!(
            !assessment
                .recommendations
                .iter()
                .any(|r| r.contains("Migrate to a hybrid/PQC certificate"))
        );
    }

    fn cert(
        subject: &str,
        issuer: &str,
        key: &str,
        signature: &str,
        is_ca: bool,
    ) -> CertificateInfo {
        CertificateInfo {
            subject: subject.to_string(),
            issuer: issuer.to_string(),
            public_key_algorithm: key.to_string(),
            signature_algorithm: signature.to_string(),
            is_ca,
            ..Default::default()
        }
    }

    fn chain_of(certificates: Vec<CertificateInfo>) -> CertificateChain {
        CertificateChain {
            chain_length: certificates.len(),
            certificates,
            chain_size_bytes: 0,
        }
    }

    /// The server authenticates with its leaf key: an ECDSA leaf signed by an
    /// ML-DSA CA is classical authentication, and an ML-DSA leaf signed by an
    /// ECDSA CA can be impersonated by forging the CA's signature.
    #[test]
    fn certificate_counts_as_pqc_only_with_a_pq_leaf_key_and_pq_signatures() {
        let migrate = "Migrate to a hybrid/PQC certificate";
        let ec_leaf_mldsa_ca = chain_of(vec![
            cert("CN=leaf", "CN=ML", "id-ecPublicKey", "ML-DSA-65", false),
            cert("CN=ML", "CN=ML", "ML-DSA-65", "ML-DSA-65", true),
        ]);
        let assessment = PqcReadinessScorer::assess(None, Some(&ec_leaf_mldsa_ca), &[]);
        assert_eq!(assessment.score, 0);
        assert!(
            assessment
                .recommendations
                .iter()
                .any(|r| r.contains(migrate))
        );

        let mldsa_leaf_ec_ca = chain_of(vec![
            cert("CN=leaf", "CN=EC", "ML-DSA-65", "ecdsa-with-SHA256", false),
            cert(
                "CN=EC",
                "CN=EC",
                "id-ecPublicKey",
                "ecdsa-with-SHA256",
                true,
            ),
        ]);
        let assessment = PqcReadinessScorer::assess(None, Some(&mldsa_leaf_ec_ca), &[]);
        assert_eq!(assessment.score, 0);
        assert!(
            !assessment
                .recommendations
                .iter()
                .any(|r| r.contains(migrate))
        );
        assert!(assessment.recommendations.iter().any(|r| r
            == "The certificate key is post-quantum, but the leaf certificate is signed with ecdsa-with-SHA256: a quantum attacker who forges that signature can impersonate the server. Use a chain signed with ML-DSA or SLH-DSA."));

        // A classical intermediate below a PQ root is named by its position;
        // the self-signed root's own signature is never verified.
        let classical_intermediate = chain_of(vec![
            cert("CN=leaf", "CN=int", "ML-DSA-65", "ML-DSA-65", false),
            cert(
                "CN=int",
                "CN=root",
                "ML-DSA-65",
                "sha256WithRSAEncryption",
                true,
            ),
        ]);
        let assessment = PqcReadinessScorer::assess(None, Some(&classical_intermediate), &[]);
        assert_eq!(assessment.score, 0);
        assert!(assessment.recommendations.iter().any(|r| {
            r.contains("certificate 2 of the served chain is signed with sha256WithRSAEncryption")
        }));

        let pq_chain_classical_root = chain_of(vec![
            cert("CN=leaf", "CN=root", "ML-DSA-65", "ML-DSA-65", false),
            cert("CN=root", "CN=root", "ML-DSA-65", "ecdsa-with-SHA384", true),
        ]);
        let assessment = PqcReadinessScorer::assess(None, Some(&pq_chain_classical_root), &[]);
        assert_eq!(assessment.score, 30);
    }

    fn tolerance(
        verdict: crate::protocols::pq_client_hello::ClientHelloToleranceVerdict,
    ) -> PqClientHelloToleranceResult {
        PqClientHelloToleranceResult {
            verdict,
            probes: Vec::new(),
            details: "probe details.".to_string(),
            address: None,
            addresses: Vec::new(),
        }
    }

    #[test]
    fn client_hello_intolerance_costs_points_and_recomputes_level() {
        use crate::protocols::pq_client_hello::ClientHelloToleranceVerdict as V;
        let groups = groups(vec![kx_group("X25519MLKEM768", false, true)]);
        let mut assessment = PqcReadinessScorer::assess(Some(&groups), None, &[]);
        assert_eq!(assessment.score, 50);

        assessment.apply_client_hello_tolerance(tolerance(V::Intolerant));

        assert_eq!(assessment.score, 50 - CLIENT_HELLO_INTOLERANCE_PENALTY);
        assert_eq!(assessment.level, PqcLevel::Partial);
        assert!(
            assessment
                .recommendations
                .iter()
                .any(|r| r.starts_with("Large ClientHello intolerance: probe details."))
        );
        assert_eq!(
            assessment.client_hello_tolerance.map(|t| t.verdict),
            Some(V::Intolerant)
        );
    }

    #[test]
    fn other_client_hello_verdicts_keep_the_score() {
        use crate::protocols::pq_client_hello::ClientHelloToleranceVerdict as V;
        for (verdict, recommends) in [
            (V::FragmentationIntolerant, true),
            (V::Tolerant, false),
            (V::Inconclusive, false),
        ] {
            let mut assessment = PqcReadinessScorer::assess(None, None, &[]);
            let (score, recommendations) = (assessment.score, assessment.recommendations.len());

            assessment.apply_client_hello_tolerance(tolerance(verdict));

            assert_eq!(assessment.score, score);
            assert_eq!(
                assessment.recommendations.len(),
                recommendations + usize::from(recommends)
            );
            assert!(assessment.client_hello_tolerance.is_some());
        }
    }

    #[test]
    fn replacing_the_client_hello_result_penalizes_once_and_swaps_the_recommendation() {
        use crate::protocols::pq_client_hello::ClientHelloToleranceVerdict as V;
        let groups = groups(vec![kx_group("X25519MLKEM768", false, true)]);
        let mut assessment = PqcReadinessScorer::assess(Some(&groups), None, &[]);
        let fragmentation = |r: &String| r.starts_with(FRAGMENTATION_RECOMMENDATION);
        let intolerance = |r: &String| r.starts_with(INTOLERANCE_RECOMMENDATION);

        assessment.apply_client_hello_tolerance(tolerance(V::FragmentationIntolerant));
        assert_eq!(assessment.score, 50);
        assessment.apply_client_hello_tolerance(tolerance(V::Intolerant));
        assert_eq!(assessment.score, 50 - CLIENT_HELLO_INTOLERANCE_PENALTY);
        assessment.apply_client_hello_tolerance(tolerance(V::Intolerant));

        assert_eq!(assessment.score, 50 - CLIENT_HELLO_INTOLERANCE_PENALTY);
        assert!(!assessment.recommendations.iter().any(fragmentation));
        assert_eq!(
            assessment
                .recommendations
                .iter()
                .filter(|r| intolerance(r))
                .count(),
            1
        );
    }

    #[test]
    fn kyber_draft_is_flagged_as_deprecated() {
        let both = groups(vec![
            kx_group("X25519Kyber768Draft00", false, true),
            kx_group("X25519MLKEM768", false, true),
        ]);
        let assessment = PqcReadinessScorer::assess(Some(&both), None, &[]);
        assert!(
            assessment
                .recommendations
                .iter()
                .any(|r| r == KYBER_DRAFT_RECOMMENDATION)
        );
        assert!(
            !assessment
                .recommendations
                .iter()
                .any(|r| r == DEPLOY_MLKEM_RECOMMENDATION)
        );

        let draft_only = groups(vec![kx_group("X25519Kyber768Draft00", false, true)]);
        let assessment = PqcReadinessScorer::assess(Some(&draft_only), None, &[]);
        assert!(
            assessment
                .recommendations
                .iter()
                .any(|r| r == KYBER_DRAFT_RECOMMENDATION)
        );
        assert!(
            assessment
                .recommendations
                .iter()
                .any(|r| r == DEPLOY_MLKEM_RECOMMENDATION)
        );
    }

    #[test]
    fn level_thresholds_follow_the_score() {
        assert_eq!(PqcLevel::from_score(24), PqcLevel::None);
        assert_eq!(PqcLevel::from_score(25), PqcLevel::Partial);
        assert_eq!(PqcLevel::from_score(60), PqcLevel::Hybrid);
        assert_eq!(PqcLevel::from_score(80), PqcLevel::Full);
    }
}
