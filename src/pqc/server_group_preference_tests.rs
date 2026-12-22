use super::*;
use crate::pqc::group_negotiation::CLASSICAL_FIRST;
use crate::pqc::{PqcLevel, PqcReadinessAssessment};
use crate::protocols::pq_client_hello::HelloProbeOutcome;
use ServerGroupPreferenceVerdict as V;

fn probe(
    outcome: HelloProbeOutcome,
    group: Option<&str>,
    post_quantum: Option<bool>,
) -> GroupNegotiationResult {
    GroupNegotiationResult {
        client_profile: CLASSICAL_FIRST.id.to_string(),
        client_profile_description: CLASSICAL_FIRST.description.to_string(),
        outcome,
        hello_retry: outcome == HelloProbeOutcome::HelloRetryRequest,
        negotiated_group: group.map(str::to_string),
        post_quantum,
        via: group.map(|_| GroupSource::KeyShare),
        ..GroupNegotiationResult::default()
    }
}

fn hrr_to_hybrid() -> GroupNegotiationResult {
    GroupNegotiationResult {
        via: Some(GroupSource::HelloRetryRequest),
        ..probe(
            HelloProbeOutcome::HelloRetryRequest,
            Some(HYBRID),
            Some(true),
        )
    }
}

fn x25519() -> GroupNegotiationResult {
    probe(HelloProbeOutcome::ServerHello, Some("x25519"), Some(false))
}

#[test]
fn every_reply_is_classified_without_overclaiming() {
    let insists = ServerGroupPreference::classify(hrr_to_hybrid(), None);
    assert_eq!(insists.verdict, V::InsistsOnPq);
    assert!(
        insists
            .detail
            .contains("X25519MLKEM768 (after HelloRetryRequest)"),
        "{}",
        insists.detail
    );

    assert_eq!(
        ServerGroupPreference::classify(x25519(), Some(true)).verdict,
        V::FollowsClient
    );
    assert_eq!(
        ServerGroupPreference::classify(x25519(), Some(false)).verdict,
        V::ClassicalOnly
    );
    let unknown = ServerGroupPreference::classify(x25519(), None);
    assert_eq!(unknown.verdict, V::Inconclusive);
    assert!(unknown.detail.contains("unknown"));

    let alert = ServerGroupPreference::classify(
        GroupNegotiationResult {
            detail: Some("alert: handshake_failure".to_string()),
            ..probe(HelloProbeOutcome::Alert, None, None)
        },
        Some(true),
    );
    assert_eq!(alert.verdict, V::Inconclusive);
    assert_eq!(alert.detail, "no group could be read (alert)");

    let ske = GroupNegotiationResult {
        via: Some(GroupSource::ServerKeyExchange),
        ..probe(
            HelloProbeOutcome::ServerHello,
            Some("secp256r1 (P-256)"),
            Some(false),
        )
    };
    assert_eq!(
        ServerGroupPreference::classify(ske, Some(true)).verdict,
        V::NotApplicable
    );
    let rsa = GroupNegotiationResult {
        detail: Some("TLS 1.2 RSA key transport: no ephemeral key exchange group".to_string()),
        ..probe(HelloProbeOutcome::ServerHello, None, None)
    };
    let rsa = ServerGroupPreference::classify(rsa, Some(true));
    assert_eq!(rsa.verdict, V::NotApplicable);
    assert_eq!(rsa.address_label(), "unresolved address");

    let labels: Vec<&str> = [
        V::InsistsOnPq,
        V::FollowsClient,
        V::ClassicalOnly,
        V::NotApplicable,
        V::Inconclusive,
    ]
    .into_iter()
    .map(V::label)
    .collect();
    assert_eq!(
        labels,
        [
            "Server insists on PQ",
            "Follows the client",
            "Classical only",
            "Not applicable (TLS 1.2)",
            "Inconclusive"
        ]
    );
    let json = serde_json::to_value(&insists).unwrap();
    assert_eq!(json["verdict"], "insists_on_pq");
    assert_eq!(json["probe"]["client_profile"], "classical-first");
    assert!(json.get("addresses").is_none());
}

fn assessment(pq_safe_groups: &[&str]) -> PqcReadinessAssessment {
    serde_json::from_value(serde_json::json!({
        "score": 50,
        "level": PqcLevel::Partial,
        "pq_safe_groups": pq_safe_groups,
        "quantum_vulnerable_only": pq_safe_groups.is_empty(),
        "hndl_risk": true,
        "recommendations": [],
    }))
    .expect("assessment JSON must deserialize")
}

fn negotiated(group: &str, post_quantum: Option<bool>) -> GroupNegotiationResult {
    GroupNegotiationResult {
        negotiated_group: Some(group.to_string()),
        post_quantum,
        ..GroupNegotiationResult::default()
    }
}

fn verdict_for(pq_safe_groups: &[&str], first: Option<GroupNegotiationResult>) -> V {
    let mut pqc = assessment(pq_safe_groups);
    pqc.negotiated_group = first;
    pqc.apply_server_group_preference(x25519(), &CLASSICAL_FIRST, None);
    pqc.server_group_preference.unwrap().verdict
}

#[test]
fn hybrid_support_comes_from_groups_or_the_negotiation_probe() {
    assert_eq!(verdict_for(&[HYBRID], None), V::FollowsClient);
    assert_eq!(
        verdict_for(&[], Some(negotiated(HYBRID, Some(true)))),
        V::FollowsClient
    );
    assert_eq!(
        verdict_for(
            &["SecP256r1MLKEM768"],
            Some(negotiated("x25519", Some(false)))
        ),
        V::ClassicalOnly
    );
    assert_eq!(
        verdict_for(&[], Some(negotiated("none", None))),
        V::Inconclusive
    );
    assert_eq!(verdict_for(&[], None), V::Inconclusive);
}

#[test]
fn hybrid_request_from_a_server_without_x25519_shows_no_preference() {
    // microsoft.com: no x25519, so it must ask for another group; with P-256
    // listed first it negotiates P-256, so it does not insist on PQ.
    let mut pqc = assessment(&[HYBRID]);
    pqc.apply_server_group_preference(hrr_to_hybrid(), &CLASSICAL_FIRST, Some(false));
    let preference = pqc.server_group_preference.as_ref().unwrap();
    assert_eq!(preference.verdict, V::Inconclusive);
    assert_eq!(
        preference.detail,
        "the server chose X25519MLKEM768 (after HelloRetryRequest), but it does not accept x25519, so the x25519-first client shows no preference"
    );
    assert!(pqc.recommendations.is_empty());

    // Measured x25519 support keeps the verdict.
    pqc.apply_server_group_preference(hrr_to_hybrid(), &CLASSICAL_FIRST, Some(true));
    assert_eq!(
        pqc.server_group_preference.as_ref().unwrap().verdict,
        V::InsistsOnPq
    );
    // A classical answer is not affected by the x25519 fact.
    pqc.apply_server_group_preference(x25519(), &CLASSICAL_FIRST, Some(false));
    assert_eq!(
        pqc.server_group_preference.as_ref().unwrap().verdict,
        V::FollowsClient
    );
}

#[test]
fn a_server_without_x25519_is_probed_with_its_classical_group_first() {
    use crate::pqc::group_negotiation::CLASSICAL_FIRST_FALLBACKS;
    let p256 = &CLASSICAL_FIRST_FALLBACKS[0];
    let fallback = |outcome, group: &str, post_quantum| GroupNegotiationResult {
        client_profile: p256.id.to_string(),
        via: Some(if outcome == HelloProbeOutcome::HelloRetryRequest {
            GroupSource::HelloRetryRequest
        } else {
            GroupSource::KeyShare
        }),
        ..probe(outcome, Some(group), Some(post_quantum))
    };
    let p256_hello = || fallback(HelloProbeOutcome::ServerHello, "secp256r1 (P-256)", false);

    // microsoft.com: P-256 and the hybrids, no x25519; it answers P-256.
    let mut pqc = assessment(&["SecP256r1MLKEM768", HYBRID]);
    pqc.apply_server_group_preference(p256_hello(), p256, Some(true));
    let preference = pqc.server_group_preference.as_ref().unwrap();
    assert_eq!(preference.verdict, V::FollowsClient);
    assert_eq!(
        preference.detail,
        "the server accepts one of SecP256r1MLKEM768, X25519MLKEM768, SecP384r1MLKEM1024 but negotiated secp256r1 (P-256) for a client listing secp256r1 (P-256) first"
    );
    assert_eq!(
        pqc.recommendations,
        [
            "Server group preference: the server accepts a post-quantum hybrid group but negotiates secp256r1 (P-256) when the client lists secp256r1 (P-256) first. Prefer a post-quantum hybrid group on the server even when the client lists a classical group first, so PQ-capable clients are not left on classical key exchange."
        ]
    );

    // A HelloRetryRequest to the paired hybrid: the server insists on PQ.
    pqc.apply_server_group_preference(
        fallback(
            HelloProbeOutcome::HelloRetryRequest,
            "SecP256r1MLKEM768",
            true,
        ),
        p256,
        Some(true),
    );
    let preference = pqc.server_group_preference.as_ref().unwrap();
    assert_eq!(preference.verdict, V::InsistsOnPq);
    assert_eq!(
        preference.detail,
        "the server chose SecP256r1MLKEM768 (after HelloRetryRequest) although the client listed secp256r1 (P-256) first and sent a key share for secp256r1 (P-256) only"
    );
    assert!(pqc.recommendations.is_empty());

    // Hybrid support from the negotiation probe only: any offered hybrid counts.
    let mut pqc = assessment(&[]);
    pqc.negotiated_group = Some(negotiated("SecP384r1MLKEM1024", Some(true)));
    pqc.apply_server_group_preference(p256_hello(), p256, Some(true));
    assert_eq!(
        pqc.server_group_preference.as_ref().unwrap().verdict,
        V::FollowsClient
    );
    // No hybrid known: classical only, and unknown stays inconclusive.
    pqc.negotiated_group = Some(negotiated("secp256r1 (P-256)", Some(false)));
    pqc.apply_server_group_preference(p256_hello(), p256, Some(true));
    assert_eq!(
        pqc.server_group_preference.as_ref().unwrap().verdict,
        V::ClassicalOnly
    );
    pqc.negotiated_group = None;
    pqc.apply_server_group_preference(p256_hello(), p256, Some(true));
    let preference = pqc.server_group_preference.as_ref().unwrap();
    assert_eq!(preference.verdict, V::Inconclusive);
    assert_eq!(
        preference.detail,
        "the server negotiated secp256r1 (P-256); whether it accepts one of SecP256r1MLKEM768, X25519MLKEM768, SecP384r1MLKEM1024 is unknown"
    );
}

#[test]
fn only_a_server_following_the_client_gets_a_recommendation() {
    let mut pqc = assessment(&[HYBRID]);
    pqc.apply_server_group_preference(x25519(), &CLASSICAL_FIRST, None);
    pqc.apply_server_group_preference(x25519(), &CLASSICAL_FIRST, None);
    assert_eq!(pqc.score, 50);
    assert_eq!(pqc.recommendations.len(), 1);
    assert_eq!(
        pqc.recommendations[0],
        "Server group preference: the server accepts X25519MLKEM768 but negotiates x25519 when the client lists x25519 first. Prefer X25519MLKEM768 on the server even when the client lists a classical group first, so PQ-capable clients are not left on classical key exchange."
    );
    // The negotiation probe's own recommendation is a different finding.
    pqc.apply_group_negotiation(negotiated("x25519", Some(false)));
    assert_eq!(pqc.recommendations.len(), 2);

    pqc.apply_server_group_preference(hrr_to_hybrid(), &CLASSICAL_FIRST, None);
    assert_eq!(pqc.recommendations.len(), 1);
    assert_eq!(
        pqc.server_group_preference.as_ref().unwrap().verdict,
        V::InsistsOnPq
    );
    let json = serde_json::to_value(&pqc).unwrap();
    assert_eq!(json["server_group_preference"]["verdict"], "insists_on_pq");
}

fn at(
    address: &str,
    result: GroupNegotiationResult,
    accepts: Option<bool>,
) -> ServerGroupPreference {
    ServerGroupPreference::classify(
        GroupNegotiationResult {
            address: Some(address.to_string()),
            ..result
        },
        accepts,
    )
}

#[test]
fn merge_keeps_the_least_post_quantum_verdict_in_any_order() {
    assert_eq!(ServerGroupPreference::merge(&[]), None);
    let insists = at("192.0.2.10:443", hrr_to_hybrid(), Some(true));
    assert_eq!(
        ServerGroupPreference::merge(std::slice::from_ref(&insists)),
        Some(insists.clone())
    );

    let follows = at("192.0.2.9:443", x25519(), Some(true));
    let unknown = at("192.0.2.11:443", x25519(), None);
    let forward =
        ServerGroupPreference::merge(&[insists.clone(), follows.clone(), unknown.clone()]).unwrap();
    let backward = ServerGroupPreference::merge(&[
        unknown.clone(),
        insists.clone(),
        follows.clone(),
        insists.clone(),
    ])
    .unwrap();
    assert_eq!(forward, backward);
    assert_eq!(forward.verdict, V::FollowsClient);
    assert_eq!(forward.follows_client_addresses, vec!["192.0.2.9:443"]);
    assert_eq!(forward.addresses.len(), 3);
    assert!(
        forward.detail.starts_with(
            "3 addresses probed: 192.0.2.9:443 Follows the client; 192.0.2.10:443 Server insists on PQ; 192.0.2.11:443 Inconclusive. 192.0.2.9:443: the server accepts"
        ),
        "{}",
        forward.detail
    );

    // A merged input is flattened; inconclusive beats insists-on-PQ.
    let nested = ServerGroupPreference::merge(&[insists.clone(), unknown.clone()]).unwrap();
    assert_eq!(nested.verdict, V::Inconclusive);
    assert!(nested.follows_client_addresses.is_empty());
    let flattened = ServerGroupPreference::merge(&[nested, follows.clone()]).unwrap();
    assert_eq!(flattened, forward);

    // TLS 1.2 (not applicable) beats follows-client.
    let tls12 = at(
        "192.0.2.12:443",
        GroupNegotiationResult {
            detail: Some("TLS 1.2 RSA key transport: no ephemeral key exchange group".to_string()),
            ..probe(HelloProbeOutcome::ServerHello, None, None)
        },
        Some(true),
    );
    assert_eq!(tls12.verdict, V::NotApplicable);
    let with_tls12 = ServerGroupPreference::merge(&[follows.clone(), tls12]).unwrap();
    assert_eq!(with_tls12.verdict, V::NotApplicable);

    let mut fleet = assessment(&[HYBRID]);
    fleet.record_server_group_preference(forward);
    assert!(
        fleet.recommendations[0].contains("negotiates x25519 on 192.0.2.9:443 when"),
        "{}",
        fleet.recommendations[0]
    );
}

#[test]
fn assessment_and_merge_events_carry_the_verdict() {
    #[derive(Clone)]
    struct LogWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for LogWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let writer_logs = std::sync::Arc::clone(&logs);
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(move || LogWriter(std::sync::Arc::clone(&writer_logs)))
        .finish();
    crate::test_tracing::with_subscriber(subscriber, || {
        ServerGroupPreference::merge(&[
            at("192.0.2.1:443", hrr_to_hybrid(), None),
            at("192.0.2.2:443", hrr_to_hybrid(), None),
        ])
    });
    let output = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
    assert!(output.contains(EVENT_ASSESSED), "{output}");
    assert!(output.contains(EVENT_MERGED), "{output}");
    assert!(output.contains("\"verdict\":\"InsistsOnPq\""), "{output}");
    assert!(output.contains("\"addresses\":2"), "{output}");
}

#[test]
fn hndl_advice_follows_the_measured_server_preference_in_any_order() {
    use crate::pqc::readiness::{HNDL_HYBRID_INSISTS_RECOMMENDATION, HNDL_HYBRID_RECOMMENDATION};
    use crate::protocols::groups::{GroupEnumerationResult, GroupType, KeyExchangeGroup};
    let group = |name: &str, quantum_vulnerable: bool| KeyExchangeGroup {
        name: name.to_string(),
        iana_value: 0,
        group_type: if quantum_vulnerable {
            GroupType::EllipticCurve
        } else {
            GroupType::PostQuantum
        },
        bits: 256,
        supported: true,
        quantum_vulnerable,
    };
    let groups = GroupEnumerationResult {
        groups: vec![group(HYBRID, false), group("x25519", true)],
        measured: true,
        details: String::new(),
    };
    let fresh = || crate::pqc::PqcReadinessScorer::assess(Some(&groups), None, &[]);
    let hndl = |a: &PqcReadinessAssessment| -> Vec<String> {
        a.recommendations
            .iter()
            .filter(|r| r.starts_with("HNDL risk"))
            .cloned()
            .collect()
    };
    assert_eq!(hndl(&fresh()), [HNDL_HYBRID_RECOMMENDATION]);

    let insists = at("192.0.2.1:443", hrr_to_hybrid(), Some(true));
    let follows = at("192.0.2.2:443", x25519(), Some(true));
    let fleet = ServerGroupPreference::merge(&[insists.clone(), follows.clone()]).unwrap();
    assert_eq!(fleet.verdict, V::FollowsClient);

    // A server measured to insist on the hybrid group is not told to prefer it.
    let mut single = fresh();
    single.record_server_group_preference(insists.clone());
    assert_eq!(hndl(&single), [HNDL_HYBRID_INSISTS_RECOMMENDATION]);
    assert!(!HNDL_HYBRID_INSISTS_RECOMMENDATION.contains("Prefer the post-quantum"));

    // Insists, then a merge in which one address follows the client: the
    // generic advice is restored, once.
    single.record_server_group_preference(fleet.clone());
    assert_eq!(hndl(&single), [HNDL_HYBRID_RECOMMENDATION]);

    // The reverse order: follows first, then an all-insisting merge.
    let mut reverse = fresh();
    reverse.record_server_group_preference(follows);
    assert_eq!(hndl(&reverse), [HNDL_HYBRID_RECOMMENDATION]);
    let all_insist =
        ServerGroupPreference::merge(&[insists, at("192.0.2.3:443", hrr_to_hybrid(), None)])
            .unwrap();
    reverse.record_server_group_preference(all_insist);
    assert_eq!(hndl(&reverse), [HNDL_HYBRID_INSISTS_RECOMMENDATION]);

    // Without a hybrid HNDL finding nothing is added.
    let mut classical = assessment(&[]);
    classical.record_server_group_preference(at("192.0.2.4:443", hrr_to_hybrid(), None));
    assert!(hndl(&classical).is_empty());
}
