use super::*;
use crate::pqc::{PqcLevel, PqcReadinessAssessment};
use crate::protocols::pq_client_hello::{HelloProbeKind, HelloProbeResult};
use crate::protocols::signatures::server_flight::KeyExchangeParams;
use crate::utils::network::Target;
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::time::Duration;

/// Local OpenSSL TLS 1.3 server offering `groups` (OpenSSL groups-list
/// syntax), optionally behind an SMTP STARTTLS dialogue. `None` when the
/// linked OpenSSL cannot offer the groups.
fn openssl_server(groups: &str, smtp: bool) -> Option<SocketAddr> {
    use openssl::ssl::{SslAcceptor, SslMethod, SslVersion};

    let key = openssl::pkey::PKey::generate_ed25519().expect("key should generate");
    let mut name = openssl::x509::X509NameBuilder::new().expect("name should build");
    name.append_entry_by_text("CN", "mx.example.test")
        .expect("CN should be set");
    let name = name.build();
    let mut cert = openssl::x509::X509::builder().expect("certificate should build");
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&openssl::asn1::Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    cert.sign(&key, openssl::hash::MessageDigest::null())
        .unwrap();
    let mut acceptor = SslAcceptor::mozilla_modern_v5(SslMethod::tls()).expect("acceptor");
    acceptor.set_private_key(&key).unwrap();
    acceptor.set_certificate(&cert.build()).unwrap();
    acceptor
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    acceptor.set_groups_list(groups).ok()?;
    Some(serve(acceptor.build(), smtp))
}

/// Local OpenSSL TLS 1.2-only server with an RSA certificate offering only
/// `cipher` (OpenSSL cipher-list syntax); `dh` installs 2048-bit RFC 5114
/// DHE parameters.
fn tls12_server(cipher: &str, dh: bool) -> SocketAddr {
    use openssl::ssl::{SslAcceptor, SslMethod, SslVersion};

    let key = openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let mut name = openssl::x509::X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "tls12.example.test")
        .unwrap();
    let name = name.build();
    let mut cert = openssl::x509::X509::builder().unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&openssl::asn1::Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    cert.sign(&key, openssl::hash::MessageDigest::sha256())
        .unwrap();
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor.set_private_key(&key).unwrap();
    acceptor.set_certificate(&cert.build()).unwrap();
    acceptor
        .set_max_proto_version(Some(SslVersion::TLS1_2))
        .unwrap();
    acceptor.set_cipher_list(cipher).unwrap();
    acceptor.set_groups_list("P-256").unwrap();
    if dh {
        acceptor
            .set_tmp_dh(&openssl::dh::Dh::get_2048_256().unwrap())
            .unwrap();
    }
    serve(acceptor.build(), false)
}

fn serve(acceptor: openssl::ssl::SslAcceptor, smtp: bool) -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
    let addr = listener.local_addr().expect("address should exist");
    std::thread::spawn(move || {
        let Some(Ok(mut stream)) = listener.incoming().next() else {
            return;
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        if smtp {
            stream.write_all(b"220 mx.example.test ESMTP\r\n").unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.starts_with("EHLO "), "{line}");
            stream
                .write_all(b"250-mx.example.test\r\n250 STARTTLS\r\n")
                .unwrap();
            line.clear();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, "STARTTLS\r\n");
            stream
                .write_all(b"220 2.0.0 Ready to start TLS\r\n")
                .unwrap();
        }
        // The probe stops at the ServerHello, so the handshake never completes.
        let _ = acceptor.accept(stream);
    });
    addr
}

fn tester(addr: SocketAddr, smtp: bool) -> PqClientHelloTester {
    let target = Target::with_ips("mx.example.test".to_string(), addr.port(), vec![addr.ip()])
        .expect("target should build");
    let starttls = smtp.then_some(crate::starttls::StarttlsProtocol::SMTP);
    PqClientHelloTester::new(target)
        .with_starttls(starttls, None)
        .with_timeouts(Duration::from_secs(2), Duration::from_secs(2))
}

#[tokio::test]
async fn smtp_starttls_server_negotiates_the_hybrid_group_the_client_prefers() {
    let Some(addr) = openssl_server("X25519:X25519MLKEM768", true) else {
        return;
    };
    let result = negotiate(&tester(addr, true), &OPENSSL_35_DEFAULT).await;

    assert_eq!(result.outcome, HelloProbeOutcome::ServerHello, "{result:?}");
    assert_eq!(result.negotiated_group.as_deref(), Some("X25519MLKEM768"));
    assert_eq!(result.post_quantum, Some(true));
    assert!(!result.hello_retry);
    assert_eq!(result.client_profile, "openssl-3.5-default");
    assert_eq!(result.label(), "X25519MLKEM768");
}

#[tokio::test]
async fn classical_only_server_negotiates_x25519() {
    let Some(addr) = openssl_server("X25519:P-256", true) else {
        return;
    };
    let result = negotiate(&tester(addr, true), &OPENSSL_35_DEFAULT).await;

    assert_eq!(result.negotiated_group.as_deref(), Some("x25519"));
    assert_eq!(result.post_quantum, Some(false));
}

#[tokio::test]
async fn server_wanting_an_unshared_group_answers_with_a_hello_retry() {
    let Some(addr) = openssl_server("P-384", false) else {
        return;
    };
    let result = negotiate(&tester(addr, false), &OPENSSL_35_DEFAULT).await;

    assert_eq!(result.outcome, HelloProbeOutcome::HelloRetryRequest);
    assert!(result.hello_retry);
    assert_eq!(
        result.negotiated_group.as_deref(),
        Some("secp384r1 (P-384)")
    );
    assert_eq!(
        result.label(),
        "secp384r1 (P-384) (after HelloRetryRequest)"
    );
}

#[tokio::test]
async fn failed_key_generation_and_missing_address_are_not_sent() {
    let target = Target {
        hostname: "mx.example.test".to_string(),
        port: 25,
        ip_addresses: Vec::new(),
    };
    let tester = PqClientHelloTester::new(target);

    let failed = negotiate_with_shares(&tester, &OPENSSL_35_DEFAULT, || {
        Err(crate::TlsError::Other("no key".to_string()))
    })
    .await;
    assert_eq!(failed.outcome, HelloProbeOutcome::NotSent);
    assert!(failed.detail.as_deref().unwrap().contains("no key"));

    let unreachable = negotiate(&tester, &OPENSSL_35_DEFAULT).await;
    assert_eq!(unreachable.outcome, HelloProbeOutcome::NotSent);
    assert_eq!(unreachable.label(), "not sent");
    assert_eq!(unreachable.negotiated_group, None);
    assert_eq!(unreachable.post_quantum, None);
}

fn probe(outcome: HelloProbeOutcome) -> GroupPreferenceProbe {
    GroupPreferenceProbe {
        hello: hello(outcome),
        tls12_key_exchange: None,
    }
}

fn hello(outcome: HelloProbeOutcome) -> HelloProbeResult {
    HelloProbeResult {
        kind: HelloProbeKind::GroupPreference,
        outcome,
        client_hello_bytes: 0,
        records: 1,
        alert: None,
        selected_group: None,
        detail: None,
    }
}

#[test]
fn tls12_and_alert_replies_explain_the_missing_group() {
    assert_eq!(
        HelloProbeKind::GroupPreference.label(),
        "client group preference (one record)"
    );
    // A HelloRetryRequest without key_share (cookie only) names no group.
    let cookie = from_probe(
        &OPENSSL_35_DEFAULT,
        probe(HelloProbeOutcome::HelloRetryRequest),
    );
    assert_eq!(cookie.label(), "no ephemeral group");
    assert_eq!(cookie.via, None);

    let alert = from_probe(
        &OPENSSL_35_DEFAULT,
        GroupPreferenceProbe {
            hello: HelloProbeResult {
                alert: Some("handshake_failure".to_string()),
                ..hello(HelloProbeOutcome::Alert)
            },
            tls12_key_exchange: None,
        },
    );
    assert_eq!(alert.detail.as_deref(), Some("alert: handshake_failure"));
    assert_eq!(alert.label(), "alert");

    let silent = from_probe(&OPENSSL_35_DEFAULT, probe(HelloProbeOutcome::Timeout));
    assert_eq!(silent.detail, None);
}

#[test]
fn profile_mirrors_the_openssl_default_group_order() {
    use crate::protocols::groups::group_name;
    let names: Vec<String> = OPENSSL_35_DEFAULT
        .groups
        .iter()
        .map(|g| group_name(*g).map_or_else(|| format!("0x{g:04x}"), str::to_string))
        .collect();
    assert_eq!(
        names,
        [
            "X25519MLKEM768",
            "x25519",
            "secp256r1 (P-256)",
            "x448",
            "secp384r1 (P-384)",
            "secp521r1 (P-521)",
            "ffdhe2048",
            "ffdhe3072"
        ]
    );
    assert!(is_post_quantum("SecP256r1MLKEM768"));
    assert!(is_post_quantum("X25519Kyber768Draft00"));
    assert!(!is_post_quantum("x25519"));
}

fn negotiated(group: &str) -> GroupNegotiationResult {
    from_probe(
        &OPENSSL_35_DEFAULT,
        GroupPreferenceProbe {
            hello: HelloProbeResult {
                selected_group: Some(group.to_string()),
                ..hello(HelloProbeOutcome::ServerHello)
            },
            tls12_key_exchange: None,
        },
    )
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

#[test]
fn classical_pick_despite_an_accepted_hybrid_group_is_recommended_against() {
    let mut overriding = assessment(&["X25519MLKEM768"]);
    overriding.apply_group_negotiation(negotiated("x25519"));
    assert_eq!(overriding.score, 50);
    assert_eq!(overriding.recommendations.len(), 1);
    assert!(
        overriding.recommendations[0].starts_with(
            "Group preference: the server accepts X25519MLKEM768 but negotiates x25519"
        )
    );

    let mut following = assessment(&["X25519MLKEM768"]);
    following.apply_group_negotiation(negotiated("X25519MLKEM768"));
    assert!(following.recommendations.is_empty());

    // A server accepting only post-quantum groups the client did not offer
    // has nothing to prefer over x25519 here.
    let mut other_pq_only = assessment(&["SecP256r1MLKEM768", "X25519Kyber768Draft00"]);
    other_pq_only.apply_group_negotiation(negotiated("x25519"));
    assert!(other_pq_only.recommendations.is_empty());

    let mut classical_only = assessment(&[]);
    classical_only.apply_group_negotiation(negotiated("x25519"));
    assert!(classical_only.recommendations.is_empty());
    assert_eq!(
        classical_only
            .negotiated_group
            .as_ref()
            .and_then(|n| n.negotiated_group.as_deref()),
        Some("x25519")
    );

    let json = serde_json::to_value(&following).unwrap();
    assert_eq!(
        json["negotiated_group"]["negotiated_group"],
        "X25519MLKEM768"
    );
    assert_eq!(json["negotiated_group"]["outcome"], "server_hello");
    assert_eq!(
        json["negotiated_group"]["client_profile"],
        "openssl-3.5-default"
    );
}

#[test]
fn completion_event_carries_profile_and_group() {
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
    crate::test_tracing::with_subscriber(subscriber, || log_done(&negotiated("X25519MLKEM768")));

    let output = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
    assert!(output.contains(EVENT_DONE), "{output}");
    assert!(
        output.contains("\"negotiated_group\":\"X25519MLKEM768\""),
        "{output}"
    );
    assert!(
        output.contains("\"client_profile\":\"openssl-3.5-default\""),
        "{output}"
    );
}

#[tokio::test]
async fn tls12_ecdhe_server_reports_the_curve_from_the_server_key_exchange() {
    let addr = tls12_server("ECDHE-RSA-AES128-GCM-SHA256", false);
    let result = negotiate(&tester(addr, false), &OPENSSL_35_DEFAULT).await;

    assert_eq!(result.outcome, HelloProbeOutcome::ServerHello, "{result:?}");
    assert_eq!(
        result.negotiated_group.as_deref(),
        Some("secp256r1 (P-256)")
    );
    assert_eq!(result.via, Some(GroupSource::ServerKeyExchange));
    assert_eq!(result.post_quantum, Some(false));
    assert_eq!(
        result.label(),
        "secp256r1 (P-256) (TLS 1.2 ServerKeyExchange)"
    );
    assert_eq!(result.address, Some(addr.to_string()));
    let json = serde_json::to_value(&result).unwrap();
    assert_eq!(json["via"], "server_key_exchange");
    assert!(json.get("addresses").is_none());
}

#[tokio::test]
async fn tls12_dhe_server_reports_the_prime_size() {
    let addr = tls12_server("DHE-RSA-AES128-GCM-SHA256", true);
    let result = negotiate(&tester(addr, false), &OPENSSL_35_DEFAULT).await;

    assert_eq!(
        result.negotiated_group.as_deref(),
        Some("DHE p=2048 bits"),
        "{result:?}"
    );
    assert_eq!(result.post_quantum, Some(false));
}

#[tokio::test]
async fn tls12_rsa_key_transport_has_no_ephemeral_group() {
    let addr = tls12_server("AES128-GCM-SHA256", false);
    let result = negotiate(&tester(addr, false), &OPENSSL_35_DEFAULT).await;

    assert_eq!(result.negotiated_group, None, "{result:?}");
    assert_eq!(result.label(), "no ephemeral group");
    assert!(
        result
            .detail
            .as_deref()
            .unwrap()
            .contains("RSA key transport")
    );
}

fn tls12(flight: KeyExchangeFlight) -> GroupNegotiationResult {
    from_probe(
        &OPENSSL_35_DEFAULT,
        GroupPreferenceProbe {
            hello: hello(HelloProbeOutcome::ServerHello),
            tls12_key_exchange: Some(flight),
        },
    )
}

#[test]
fn tls12_key_exchange_parameters_are_named() {
    let ske = |ecdhe: bool, body: Vec<u8>| {
        let params = if ecdhe {
            KeyExchangeParams::Ecdh
        } else {
            KeyExchangeParams::FiniteField
        };
        tls12(KeyExchangeFlight::KeyExchange {
            suite: 0xc02f,
            params,
            body,
        })
    };
    assert_eq!(
        ske(true, vec![3, 0x00, 0x1d, 1, 9])
            .negotiated_group
            .as_deref(),
        Some("x25519")
    );
    assert_eq!(
        ske(true, vec![3, 0xfe, 0x01]).negotiated_group.as_deref(),
        Some("0xfe01")
    );
    assert_eq!(
        ske(true, vec![1, 0, 0]).negotiated_group.as_deref(),
        Some("explicit ECDHE curve parameters")
    );
    // An RFC 7919 ffdhe2048 prime: ones, the base-e prefix, ..., ones.
    let mut ffdhe = vec![0xffu8; 8];
    ffdhe.extend_from_slice(&[0xad, 0xf8, 0x54, 0x58, 0xa2, 0xbb, 0x4a, 0x9a]);
    ffdhe.resize(248, 0x5a);
    ffdhe.extend_from_slice(&[0xff; 8]);
    let dh = |prime: &[u8]| {
        let mut body = (prime.len() as u16).to_be_bytes().to_vec();
        body.extend_from_slice(prime);
        body.extend_from_slice(&[0, 1, 2]);
        ske(false, body)
    };
    let named = dh(&ffdhe);
    assert_eq!(named.negotiated_group.as_deref(), Some("ffdhe2048"));
    assert_eq!(named.post_quantum, Some(false));
    // A leading zero byte and a non-ffdhe prime of 1023 bits.
    let mut odd = vec![0u8, 0x7f];
    odd.extend_from_slice(&[0x11; 127]);
    assert_eq!(
        dh(&odd).negotiated_group.as_deref(),
        Some("DHE p=1023 bits")
    );

    for truncated in [
        ske(true, Vec::new()),
        ske(false, vec![0, 9, 1]),
        dh(&[0, 0]),
    ] {
        assert_eq!(truncated.negotiated_group, None);
        assert!(truncated.detail.as_deref().unwrap().contains("truncated"));
    }
    let cut = tls12(KeyExchangeFlight::Undetermined);
    assert!(cut.detail.as_deref().unwrap().contains("flight ended"));
    assert_eq!(tls12(KeyExchangeFlight::Alert(Some(40))).detail, cut.detail);
}

fn at(address: &str, group: Option<&str>, post_quantum: Option<bool>) -> GroupNegotiationResult {
    GroupNegotiationResult {
        negotiated_group: group.map(str::to_string),
        post_quantum,
        address: Some(address.to_string()),
        outcome: HelloProbeOutcome::ServerHello,
        ..GroupNegotiationResult::default()
    }
}

#[test]
fn merge_is_conservative_per_address_and_order_independent() {
    assert_eq!(GroupNegotiationResult::merge(&[]), None);
    let pq = at("192.0.2.10:443", Some("X25519MLKEM768"), Some(true));
    assert_eq!(
        GroupNegotiationResult::merge(std::slice::from_ref(&pq)),
        Some(pq.clone())
    );

    let classical = GroupNegotiationResult {
        detail: Some("TLS 1.2: group read".to_string()),
        ..at("192.0.2.9:443", Some("x25519"), Some(false))
    };
    let unknown = at("192.0.2.11:443", None, None);
    let forward =
        GroupNegotiationResult::merge(&[pq.clone(), classical.clone(), unknown.clone()]).unwrap();
    let backward = GroupNegotiationResult::merge(&[
        unknown.clone(),
        pq.clone(),
        classical.clone(),
        pq.clone(),
    ])
    .unwrap();
    assert_eq!(forward, backward);
    assert_eq!(forward.negotiated_group.as_deref(), Some("x25519"));
    assert_eq!(forward.post_quantum, Some(false));
    assert_eq!(forward.address, None);
    assert_eq!(forward.classical_addresses, vec!["192.0.2.9:443"]);
    let order: Vec<&str> = forward
        .addresses
        .iter()
        .map(GroupNegotiationResult::address_label)
        .collect();
    assert_eq!(order, ["192.0.2.9:443", "192.0.2.10:443", "192.0.2.11:443"]);
    assert_eq!(forward.label(), "x25519 (1 of 3 addresses)");
    assert_eq!(
        forward.detail.as_deref(),
        Some(
            "3 addresses probed: 192.0.2.9:443 x25519; 192.0.2.10:443 X25519MLKEM768; 192.0.2.11:443 no ephemeral group. 192.0.2.9:443: TLS 1.2: group read"
        )
    );

    // An already merged input is flattened; unknown beats post-quantum.
    let nested = GroupNegotiationResult::merge(&[pq.clone(), unknown.clone()]).unwrap();
    assert_eq!(nested.post_quantum, None);
    assert!(nested.classical_addresses.is_empty());
    let unresolved = GroupNegotiationResult {
        address: None,
        ..pq.clone()
    };
    let flattened = GroupNegotiationResult::merge(&[nested, unresolved]).unwrap();
    assert_eq!(flattened.addresses.len(), 3);
    assert_eq!(flattened.addresses[0].address_label(), "unresolved address");
    let json = serde_json::to_value(&flattened).unwrap();
    assert_eq!(json["addresses"].as_array().unwrap().len(), 3);
}

#[test]
fn a_merged_negotiation_replaces_the_earlier_recommendation() {
    let mut fleet = assessment(&["X25519MLKEM768"]);
    fleet.apply_group_negotiation(at("192.0.2.1:443", Some("x25519"), Some(false)));
    let merged = GroupNegotiationResult::merge(&[
        at("192.0.2.1:443", Some("x25519"), Some(false)),
        at("192.0.2.2:443", Some("X25519MLKEM768"), Some(true)),
    ])
    .unwrap();
    fleet.apply_group_negotiation(merged);
    assert_eq!(fleet.recommendations.len(), 1);
    assert!(
        fleet.recommendations[0]
            .contains("negotiates x25519 (1 of 2 addresses) on 192.0.2.1:443 with"),
        "{}",
        fleet.recommendations[0]
    );
}

#[tokio::test]
async fn classical_first_client_reveals_whether_the_server_insists_on_the_hybrid() {
    use crate::pqc::server_group_preference::{
        ServerGroupPreference, ServerGroupPreferenceVerdict as V,
    };
    // OpenSSL 3.5 tuple syntax: the first tuple is preferred over the client's
    // key share, so the server asks for X25519MLKEM768 with a HelloRetryRequest.
    let Some(insisting) = openssl_server("X25519MLKEM768 / X25519", false) else {
        return;
    };
    let probe = negotiate(&tester(insisting, false), &CLASSICAL_FIRST).await;
    assert_eq!(
        probe.outcome,
        HelloProbeOutcome::HelloRetryRequest,
        "{probe:?}"
    );
    assert_eq!(probe.negotiated_group.as_deref(), Some("X25519MLKEM768"));
    assert_eq!(probe.client_profile, "classical-first");
    assert_eq!(
        ServerGroupPreference::classify(probe, None).verdict,
        V::InsistsOnPq
    );

    // One tuple: the client's x25519 key share is used without a retry.
    let Some(following) = openssl_server("X25519:X25519MLKEM768", false) else {
        return;
    };
    let probe = negotiate(&tester(following, false), &CLASSICAL_FIRST).await;
    assert_eq!(probe.outcome, HelloProbeOutcome::ServerHello, "{probe:?}");
    assert_eq!(probe.negotiated_group.as_deref(), Some("x25519"));
    assert_eq!(
        ServerGroupPreference::classify(probe, Some(true)).verdict,
        V::FollowsClient
    );
}

#[tokio::test]
async fn fallback_clients_send_a_key_share_the_server_accepts() {
    // A server with only the fallback's classical group answers with a
    // ServerHello for it, so the key share is a valid point or public key.
    for (profile, server_group, expected) in [
        (0, "P-256", "secp256r1 (P-256)"),
        (1, "P-384", "secp384r1 (P-384)"),
        (2, "P-521", "secp521r1 (P-521)"),
        (3, "X448", "x448"),
    ] {
        let profile = &CLASSICAL_FIRST_FALLBACKS[profile];
        let Some(server) = openssl_server(server_group, false) else {
            return;
        };
        let probe = negotiate(&tester(server, false), profile).await;
        assert_eq!(probe.outcome, HelloProbeOutcome::ServerHello, "{probe:?}");
        assert_eq!(probe.negotiated_group.as_deref(), Some(expected));
        assert_eq!(probe.client_profile, profile.id);
        assert_eq!(profile.classical_group(), expected);
    }
}

#[tokio::test]
async fn p256_first_client_reveals_whether_the_server_insists_on_the_hybrid() {
    use crate::pqc::server_group_preference::{
        ServerGroupPreference, ServerGroupPreferenceVerdict as V,
    };
    let p256 = &CLASSICAL_FIRST_FALLBACKS[0];
    assert_eq!(
        p256.hybrid_groups(),
        ["SecP256r1MLKEM768", "X25519MLKEM768", "SecP384r1MLKEM1024"]
    );
    let Some(insisting) = openssl_server("SecP256r1MLKEM768 / P-256", false) else {
        return;
    };
    let probe = negotiate(&tester(insisting, false), p256).await;
    assert_eq!(
        probe.outcome,
        HelloProbeOutcome::HelloRetryRequest,
        "{probe:?}"
    );
    assert_eq!(probe.negotiated_group.as_deref(), Some("SecP256r1MLKEM768"));
    assert_eq!(
        ServerGroupPreference::classify_for(probe, p256, Some(true), Some(true)).verdict,
        V::InsistsOnPq
    );

    // microsoft.com's behaviour: P-256 listed first is used without a retry.
    let Some(following) = openssl_server("P-256:SecP256r1MLKEM768:X25519MLKEM768", false) else {
        return;
    };
    let probe = negotiate(&tester(following, false), p256).await;
    assert_eq!(probe.outcome, HelloProbeOutcome::ServerHello, "{probe:?}");
    assert_eq!(probe.negotiated_group.as_deref(), Some("secp256r1 (P-256)"));
    assert_eq!(
        ServerGroupPreference::classify_for(probe, p256, Some(true), Some(true)).verdict,
        V::FollowsClient
    );
}
