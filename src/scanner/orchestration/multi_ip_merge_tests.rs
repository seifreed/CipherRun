use super::*;
use crate::protocols::Protocol;
use crate::scanner::{AdvancedResults, ScanResults};

fn backend(ip: &str, advanced: AdvancedResults) -> SingleIpScanResult {
    SingleIpScanResult {
        ip: ip.parse().unwrap(),
        scan_result: ScanResults {
            advanced: Some(advanced),
            ..Default::default()
        },
        scan_duration_ms: 0,
        error: None,
    }
}

fn sim(
    id: &str,
    success: bool,
    inconclusive: bool,
    protocol: Option<Protocol>,
) -> ClientSimulationResult {
    ClientSimulationResult {
        client_name: id.to_uppercase(),
        client_id: id.to_string(),
        success,
        protocol,
        cipher: None,
        error: (!success).then(|| "alert 40".to_string()),
        handshake_time_ms: None,
        alpn: None,
        key_exchange: None,
        forward_secrecy: success,
        certificate_type: None,
        inconclusive,
        client_certificate_required: false,
    }
}

fn sims_backend(ip: &str, sims: Vec<ClientSimulationResult>) -> SingleIpScanResult {
    backend(
        ip,
        AdvancedResults {
            client_simulations: Some(sims),
            ..Default::default()
        },
    )
}

type Outcome = (String, bool, bool, Option<Protocol>, Option<String>);

fn outcomes(merged: &[ClientSimulationResult]) -> Vec<Outcome> {
    merged
        .iter()
        .map(|s| {
            (
                s.client_id.clone(),
                s.success,
                s.inconclusive,
                s.protocol,
                s.error.clone(),
            )
        })
        .collect()
}

#[test]
fn a_client_failing_on_one_backend_fails_and_names_it_in_any_order() {
    let a = sims_backend(
        "192.0.2.1",
        vec![
            sim("chrome", true, false, Some(Protocol::TLS13)),
            sim("java", true, false, Some(Protocol::TLS13)),
            sim("ie", false, false, None),
        ],
    );
    let b = sims_backend(
        "192.0.2.2",
        vec![
            sim("chrome", false, false, None),
            sim("java", true, false, Some(Protocol::TLS12)),
            sim("ie", false, false, None),
            sim("safari", false, true, None),
        ],
    );
    let forward = worst_client_simulations(&[&a, &b]).unwrap();
    let reverse = worst_client_simulations(&[&b, &a]).unwrap();
    assert_eq!(outcomes(&forward), outcomes(&reverse));
    assert_eq!(
        outcomes(&forward),
        vec![
            (
                "chrome".into(),
                false,
                false,
                None,
                Some("192.0.2.2: alert 40".into())
            ),
            ("java".into(), true, false, Some(Protocol::TLS12), None),
            // Failing everywhere: no single backend to blame.
            ("ie".into(), false, false, None, Some("alert 40".into())),
            ("safari".into(), false, true, None, Some("alert 40".into())),
        ]
    );

    // A failure without an error message still names the backend.
    let mut silent = sim("chrome", false, true, None);
    silent.error = None;
    let c = sims_backend("192.0.2.3", vec![silent]);
    let merged = worst_client_simulations(&[&a, &c]).unwrap();
    assert_eq!(
        merged[0].error.as_deref(),
        Some("192.0.2.3: handshake failed")
    );
}

#[test]
fn a_backend_requiring_a_client_certificate_is_the_merged_simulation() {
    // Regression: both backends negotiate, so the outcomes tied and the
    // first backend's plain success hid that the other refuses clients
    // without a certificate, while the merged client authentication said
    // `required`.
    let open = sims_backend(
        "192.0.2.1",
        vec![sim("chrome", true, false, Some(Protocol::TLS13))],
    );
    let mut needs_certificate = sim("chrome", true, false, Some(Protocol::TLS13));
    needs_certificate.client_certificate_required = true;
    let locked = sims_backend("192.0.2.2", vec![needs_certificate]);
    for order in [[&open, &locked], [&locked, &open]] {
        let merged = worst_client_simulations(&order).unwrap();
        assert!(merged[0].success);
        assert!(merged[0].client_certificate_required);
    }
}

#[test]
fn no_backend_with_client_simulations_has_none() {
    let empty = backend("192.0.2.1", AdvancedResults::default());
    assert!(worst_client_simulations(&[&empty]).is_none());
}

fn intolerance(ext: bool, inconclusive: bool, detail: &str) -> IntoleranceTestResult {
    IntoleranceTestResult {
        extension_intolerance: ext,
        version_intolerance: !ext,
        long_handshake_intolerance: ext,
        incorrect_sni_alerts: ext,
        uses_common_dh_primes: ext,
        inconclusive,
        inconclusive_checks: if inconclusive {
            vec!["version".into()]
        } else {
            Vec::new()
        },
        details: HashMap::from([
            ("shared".to_string(), "same".to_string()),
            ("probe".to_string(), detail.to_string()),
        ]),
    }
}

fn intolerance_backend(ip: &str, result: Option<IntoleranceTestResult>) -> SingleIpScanResult {
    backend(
        ip,
        AdvancedResults {
            intolerance: result,
            ..Default::default()
        },
    )
}

#[test]
fn intolerant_on_any_backend_is_intolerant_in_any_order() {
    let a = intolerance_backend("192.0.2.1", Some(intolerance(false, false, "ok")));
    let b = intolerance_backend("192.0.2.2", Some(intolerance(true, true, "alert")));
    let forward = worst_intolerance(&[&a, &b]).unwrap();
    let reverse = worst_intolerance(&[&b, &a]).unwrap();
    assert_eq!(
        serde_json::to_value(&forward).unwrap(),
        serde_json::to_value(&reverse).unwrap()
    );
    assert!(forward.extension_intolerance && forward.version_intolerance);
    assert!(forward.long_handshake_intolerance && forward.incorrect_sni_alerts);
    assert!(forward.uses_common_dh_primes && forward.inconclusive);
    assert_eq!(forward.inconclusive_checks, vec!["version".to_string()]);
    assert_eq!(forward.details["shared"], "same");
    assert_eq!(forward.details["probe (192.0.2.1)"], "ok");
    assert_eq!(forward.details["probe (192.0.2.2)"], "alert");
}

#[test]
fn intolerance_unmeasured_on_a_backend_is_inconclusive() {
    let a = intolerance_backend("192.0.2.1", Some(intolerance(false, false, "ok")));
    let b = intolerance_backend("192.0.2.2", None);
    let merged = worst_intolerance(&[&b, &a]).unwrap();
    assert!(merged.inconclusive);
    assert_eq!(
        merged.inconclusive_checks,
        vec!["not measured on 192.0.2.2".to_string()]
    );
    assert_eq!(merged.details["probe"], "ok");
    assert!(worst_intolerance(&[&b]).is_none());

    // A single reporting backend is passed through unchanged.
    let alone = worst_intolerance(&[&a]).unwrap();
    assert_eq!(
        serde_json::to_value(alone).unwrap(),
        serde_json::to_value(intolerance(false, false, "ok")).unwrap()
    );
}

fn alpn(enabled: bool, protocols: &[&str], negotiated: Option<&str>, spdy: bool) -> AlpnReport {
    AlpnReport {
        alpn_enabled: enabled,
        alpn_result: AlpnResult {
            supported_protocols: protocols.iter().map(|p| p.to_string()).collect(),
            http2_supported: protocols.contains(&"h2"),
            http3_supported: protocols.contains(&"h3"),
            http3_inconclusive: false,
            negotiated_protocol: negotiated.map(str::to_string),
            details: vec![format!("offers {}", protocols.len())],
            inconclusive: spdy,
        },
        spdy_supported: spdy,
        recommendations: vec!["enable h2".to_string()],
        inconclusive: false,
    }
}

fn alpn_backend(ip: &str, report: Option<AlpnReport>) -> SingleIpScanResult {
    backend(
        ip,
        AdvancedResults {
            alpn_result: report,
            ..Default::default()
        },
    )
}

#[test]
fn alpn_keeps_what_every_backend_offers_and_notes_each_in_any_order() {
    let a = alpn_backend(
        "192.0.2.1",
        Some(alpn(true, &["h2", "http/1.1"], Some("h2"), false)),
    );
    let b = alpn_backend(
        "192.0.2.2",
        Some(alpn(true, &["http/1.1"], Some("http/1.1"), true)),
    );
    let forward = worst_alpn(&[&a, &b]).unwrap();
    let reverse = worst_alpn(&[&b, &a]).unwrap();
    assert_eq!(
        serde_json::to_value(&forward).unwrap(),
        serde_json::to_value(&reverse).unwrap()
    );
    assert!(forward.alpn_enabled);
    assert_eq!(
        forward.alpn_result.supported_protocols,
        vec!["http/1.1".to_string()]
    );
    assert!(!forward.alpn_result.http2_supported);
    assert_eq!(forward.alpn_result.negotiated_protocol, None);
    assert!(forward.spdy_supported && forward.alpn_result.inconclusive);
    assert!(forward.inconclusive);
    assert_eq!(forward.recommendations, vec!["enable h2".to_string()]);
    assert_eq!(
        forward.alpn_result.details,
        vec![
            "offers 2".to_string(),
            "offers 1".to_string(),
            "192.0.2.1: h2, http/1.1".to_string(),
            "192.0.2.2: http/1.1".to_string(),
        ]
    );
}

#[test]
fn alpn_http3_unknown_on_a_backend_keeps_the_merge_unknown() {
    let h3 = alpn_backend(
        "192.0.2.1",
        Some(alpn(true, &["h2", "h3"], Some("h2"), false)),
    );
    let mut no_quic = alpn(true, &["h2"], Some("h2"), false);
    no_quic.alpn_result.http3_inconclusive = true;
    let no_quic = alpn_backend("192.0.2.2", Some(no_quic));

    let merged = worst_alpn(&[&h3, &no_quic]).unwrap();
    assert!(!merged.alpn_result.http3_supported);
    assert!(merged.alpn_result.http3_inconclusive);

    // Every backend completed an HTTP/3 request: supported, not unknown.
    let merged = worst_alpn(&[&h3, &h3]).unwrap();
    assert!(merged.alpn_result.http3_supported);
    assert!(!merged.alpn_result.http3_inconclusive);
}

#[test]
fn alpn_disabled_or_unmeasured_on_a_backend() {
    let a = alpn_backend("192.0.2.1", Some(alpn(true, &["h2"], Some("h2"), false)));
    let off = alpn_backend("192.0.2.2", Some(alpn(false, &["h2"], Some("h2"), false)));
    let unmeasured = alpn_backend("192.0.2.3", None);

    let merged = worst_alpn(&[&a, &off]).unwrap();
    assert!(!merged.alpn_enabled);
    assert!(merged.alpn_result.supported_protocols.is_empty());
    assert_eq!(
        merged.alpn_result.negotiated_protocol.as_deref(),
        Some("h2")
    );
    assert!(
        merged
            .alpn_result
            .details
            .contains(&"192.0.2.2: no ALPN protocol".to_string())
    );

    let merged = worst_alpn(&[&unmeasured, &a]).unwrap();
    assert!(merged.inconclusive);
    assert_eq!(
        merged.alpn_result.supported_protocols,
        vec!["h2".to_string()]
    );
    assert_eq!(
        merged.alpn_result.details,
        vec![
            "offers 1".to_string(),
            "192.0.2.3: ALPN not measured".to_string()
        ]
    );
    assert!(worst_alpn(&[&unmeasured]).is_none());
}

fn schemes(entries: &[(&str, u16, bool)], inconclusive: bool) -> SignatureEnumerationResult {
    SignatureEnumerationResult {
        algorithms: entries
            .iter()
            .map(|(name, iana_value, supported)| SignatureAlgorithm {
                name: name.to_string(),
                iana_value: *iana_value,
                supported: *supported,
            })
            .collect(),
        inconclusive,
    }
}

fn schemes_backend(ip: &str, result: Option<SignatureEnumerationResult>) -> SingleIpScanResult {
    backend(
        ip,
        AdvancedResults {
            signature_algorithms: result,
            ..Default::default()
        },
    )
}

fn accepted(result: &SignatureEnumerationResult) -> Vec<(String, bool)> {
    let mut list: Vec<_> = result
        .algorithms
        .iter()
        .map(|a| (a.name.clone(), a.supported))
        .collect();
    list.sort();
    list
}

#[test]
fn a_scheme_accepted_by_any_backend_is_accepted_in_any_order() {
    let a = schemes_backend(
        "192.0.2.1",
        Some(schemes(
            &[
                ("rsa_pkcs1_sha1", 0x0201, false),
                ("ecdsa_sha256", 0x0403, true),
            ],
            false,
        )),
    );
    let b = schemes_backend(
        "192.0.2.2",
        Some(schemes(
            &[("rsa_pkcs1_sha1", 0x0201, true), ("rsa_md5", 0x0101, true)],
            true,
        )),
    );
    let forward = union_signature_algorithms(&[&a, &b]).unwrap();
    let reverse = union_signature_algorithms(&[&b, &a]).unwrap();
    assert_eq!(accepted(&forward), accepted(&reverse));
    assert_eq!(
        accepted(&forward),
        vec![
            ("ecdsa_sha256".to_string(), true),
            ("rsa_md5".to_string(), true),
            ("rsa_pkcs1_sha1".to_string(), true),
        ]
    );
    assert!(forward.inconclusive);

    let unmeasured = schemes_backend("192.0.2.3", None);
    let merged = union_signature_algorithms(&[&unmeasured, &a]).unwrap();
    assert!(merged.inconclusive);
    assert!(!union_signature_algorithms(&[&a]).unwrap().inconclusive);
    assert!(union_signature_algorithms(&[&unmeasured]).is_none());
}

fn ca(name: &str) -> ClientCA {
    ClientCA {
        distinguished_name: name.to_string(),
        organization: None,
        common_name: None,
    }
}

fn cas_backend(ip: &str, result: Option<ClientCAsResult>) -> SingleIpScanResult {
    backend(
        ip,
        AdvancedResults {
            client_cas: result,
            ..Default::default()
        },
    )
}

#[test]
fn client_cas_are_united_and_any_request_counts_in_any_order() {
    let a = cas_backend(
        "192.0.2.1",
        Some(ClientCAsResult {
            cas: vec![ca("CN=A"), ca("CN=B")],
            requires_client_auth: true,
            inconclusive: false,
            client_auth: None,
        }),
    );
    let b = cas_backend(
        "192.0.2.2",
        Some(ClientCAsResult {
            cas: vec![ca("CN=B"), ca("CN=C")],
            requires_client_auth: false,
            inconclusive: true,
            client_auth: None,
        }),
    );
    let names = |r: &ClientCAsResult| {
        let mut names: Vec<_> = r.cas.iter().map(|c| c.distinguished_name.clone()).collect();
        names.sort();
        names
    };
    let forward = union_client_cas(&[&a, &b]).unwrap();
    let reverse = union_client_cas(&[&b, &a]).unwrap();
    assert_eq!(names(&forward), names(&reverse));
    assert_eq!(names(&forward), vec!["CN=A", "CN=B", "CN=C"]);
    assert!(forward.requires_client_auth && forward.inconclusive);

    let unmeasured = cas_backend("192.0.2.3", None);
    assert!(union_client_cas(&[&unmeasured, &a]).unwrap().inconclusive);
    assert!(!union_client_cas(&[&a]).unwrap().inconclusive);
    assert!(union_client_cas(&[&unmeasured]).is_none());
}

#[test]
fn client_auth_mode_is_the_strictest_backend_mode() {
    use crate::protocols::client_cas::ClientAuthMode;
    let with_mode = |ip: &str, mode: Option<ClientAuthMode>| {
        cas_backend(
            ip,
            Some(ClientCAsResult {
                cas: Vec::new(),
                requires_client_auth: mode.is_some_and(|mode| mode != ClientAuthMode::None),
                inconclusive: false,
                client_auth: mode,
            }),
        )
    };
    let none = with_mode("192.0.2.1", Some(ClientAuthMode::None));
    let optional = with_mode("192.0.2.2", Some(ClientAuthMode::Optional));
    let required = with_mode("192.0.2.3", Some(ClientAuthMode::Required));
    let unknown = with_mode("192.0.2.4", None);
    let unmeasured = cas_backend("192.0.2.5", None);
    let mode = |backends: &[&SingleIpScanResult]| union_client_cas(backends).unwrap().client_auth;
    assert_eq!(mode(&[&none, &optional]), Some(ClientAuthMode::Optional));
    assert_eq!(mode(&[&unknown, &required]), Some(ClientAuthMode::Required));
    assert_eq!(
        mode(&[&unmeasured, &required]),
        Some(ClientAuthMode::Required)
    );
    assert_eq!(mode(&[&none, &unknown]), None);
    assert_eq!(mode(&[&unmeasured, &none]), None);
    assert_eq!(mode(&[&none]), Some(ClientAuthMode::None));
}

fn edge_backend(
    ip: &str,
    cdn: Option<(bool, Option<&str>, f32, &[&str])>,
    lb: Option<(bool, Option<&str>, bool, &[&str])>,
) -> SingleIpScanResult {
    backend(
        ip,
        AdvancedResults {
            cdn_detection: cdn.map(|(is_cdn, provider, confidence, indicators)| CdnDetection {
                is_cdn,
                cdn_provider: provider.map(str::to_string),
                confidence,
                indicators: indicators.iter().map(|i| i.to_string()).collect(),
            }),
            load_balancer_info: lb.map(|(detected, lb_type, sticky, indicators)| {
                LoadBalancerInfo {
                    detected,
                    lb_type: lb_type.map(str::to_string),
                    sticky_sessions: sticky,
                    indicators: indicators.iter().map(|i| i.to_string()).collect(),
                }
            }),
            ..Default::default()
        },
    )
}

#[test]
fn cdn_and_load_balancer_evidence_of_every_backend_is_kept_in_any_order() {
    let a = edge_backend(
        "192.0.2.1",
        Some((false, None, 0.0, &["server: nginx"])),
        Some((false, None, false, &[])),
    );
    let b = edge_backend(
        "192.0.2.2",
        Some((true, Some("Cloudflare"), 0.9, &["cf-ray"])),
        Some((true, Some("F5 BIG-IP"), true, &["BIGipServer cookie"])),
    );
    let json =
        |v: &dyn Fn(&[&SingleIpScanResult]) -> serde_json::Value| (v(&[&a, &b]), v(&[&b, &a]));
    let (cdn, cdn_rev) = json(&|r| serde_json::to_value(merged_cdn_detection(r)).unwrap());
    assert_eq!(cdn, cdn_rev);
    let cdn = merged_cdn_detection(&[&a, &b]).unwrap();
    assert!(cdn.is_cdn);
    assert_eq!(cdn.cdn_provider.as_deref(), Some("Cloudflare"));
    assert_eq!(cdn.confidence, 0.9);
    assert_eq!(
        cdn.indicators,
        vec!["192.0.2.1: server: nginx", "192.0.2.2: cf-ray"]
    );
    let (lb, lb_rev) = json(&|r| serde_json::to_value(merged_load_balancer(r)).unwrap());
    assert_eq!(lb, lb_rev);
    let lb = merged_load_balancer(&[&a, &b]).unwrap();
    assert!(lb.detected && lb.sticky_sessions);
    assert_eq!(lb.lb_type.as_deref(), Some("F5 BIG-IP"));
    assert_eq!(lb.indicators, vec!["192.0.2.2: BIGipServer cookie"]);

    // Two providers are both named; identical evidence is not prefixed.
    let c = edge_backend(
        "192.0.2.3",
        Some((true, Some("Akamai"), 0.5, &["cf-ray"])),
        None,
    );
    let d = edge_backend(
        "192.0.2.4",
        Some((true, Some("Cloudflare"), 0.5, &["cf-ray"])),
        None,
    );
    let both = merged_cdn_detection(&[&d, &c]).unwrap();
    assert_eq!(both.cdn_provider.as_deref(), Some("Akamai, Cloudflare"));
    assert_eq!(both.indicators, vec!["cf-ray"]);
    assert!(merged_load_balancer(&[&c, &d]).is_none());
    assert!(merged_cdn_detection(&[&edge_backend("192.0.2.5", None, None)]).is_none());
}

fn http_backend(ip: &str, scan_result: ScanResults) -> SingleIpScanResult {
    SingleIpScanResult {
        ip: ip.parse().unwrap(),
        scan_result,
        scan_duration_ms: 0,
        error: None,
    }
}

#[test]
fn http_headers_merge_to_the_worst_backend_in_any_order() {
    use crate::scanner::test_support::http_scan;
    let strong = http_backend(
        "192.0.2.1",
        http_scan(
            105,
            &[("content-security-policy", "csp-implemented-with-no-unsafe")],
            &["Shared issue"],
            None,
            Some(31_536_000),
        ),
    );
    let weak = http_backend(
        "192.0.2.2",
        http_scan(
            40,
            &[("content-security-policy", "csp-not-implemented")],
            &["Shared issue", "CSP missing"],
            Some("https://example.com/"),
            Some(300),
        ),
    );
    let tied = http_backend(
        "192.0.2.3",
        http_scan(40, &[], &["Shared issue"], None, None),
    );
    let unrelated = http_backend("192.0.2.4", ScanResults::default());
    for order in [
        vec![&strong, &weak, &tied],
        vec![&tied, &weak, &strong],
        vec![&weak, &tied, &strong],
    ] {
        let merged = worst_http(&order).unwrap().http_headers.unwrap();
        // The lowest score wins; on a tie the lowest address supplies it.
        assert_eq!(merged.score, 40);
        assert_eq!(merged.observatory_tests[0].result, "csp-not-implemented");
        assert_eq!(merged.redirect_chain[0].location, "https://example.com/");
        let issues: Vec<_> = merged
            .issues
            .iter()
            .map(|i| i.description.as_str())
            .collect();
        assert_eq!(issues, ["Shared issue", "192.0.2.2: CSP missing"]);
        // A backend without HSTS beats any max-age.
        assert!(!merged.hsts_analysis.unwrap().enabled);
    }
    let with_hsts = worst_http(&[&weak, &strong]).unwrap().http_headers.unwrap();
    assert_eq!(with_hsts.hsts_analysis.unwrap().max_age, Some(300));

    // A backend without headers is named and leaves no fleet-wide HSTS.
    let partial = worst_http(&[&unrelated, &strong])
        .unwrap()
        .http_headers
        .unwrap();
    assert_eq!(partial.score, 105);
    assert!(partial.hsts_analysis.is_none());
    assert_eq!(
        partial.issues.last().unwrap().description,
        "192.0.2.4: HTTP headers not collected"
    );
    assert!(worst_http(&[&unrelated]).is_none());
}
