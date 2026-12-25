use super::*;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

struct StaticNames(Result<Vec<String>>);

#[async_trait]
impl NameSource for StaticNames {
    async fn names(&self, _domain: &str) -> Result<Vec<String>> {
        match &self.0 {
            Ok(names) => Ok(names.clone()),
            Err(_) => Err(crate::TlsError::HttpError {
                status: 503,
                details: "unavailable".to_string(),
            }),
        }
    }
}

fn names(list: &[&str]) -> StaticNames {
    StaticNames(Ok(list.iter().map(|n| n.to_string()).collect()))
}

static NO_NAMES: StaticNames = StaticNames(Ok(Vec::new()));

fn failing() -> StaticNames {
    StaticNames(Err(crate::TlsError::Other("down".to_string())))
}

struct MapResolver(HashMap<&'static str, Vec<IpAddr>>);

#[async_trait]
impl HostResolver for MapResolver {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        self.0
            .get(host)
            .cloned()
            .ok_or_else(|| crate::TlsError::Other(format!("NXDOMAIN {host}")))
    }
}

fn ip(value: &str) -> IpAddr {
    value.parse().unwrap()
}

/// Hybrid for `pq.*`, hangs for `slow.*`, classical otherwise; records calls.
#[derive(Default)]
struct FakeProber(Mutex<Vec<(String, IpAddr, u16)>>);

#[async_trait]
impl SiblingProber for FakeProber {
    async fn probe(&self, host: &str, ip: IpAddr, port: u16) -> SiblingProbeResult {
        self.0.lock().unwrap().push((host.to_string(), ip, port));
        if host.starts_with("slow.") {
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
        if host.starts_with("bad.") {
            SiblingProbeResult {
                status: SiblingPqcStatus::Error,
                negotiated_group: None,
                error: Some("Invalid target hostname".into()),
            }
        } else if host.starts_with("pq.") {
            SiblingProbeResult {
                status: SiblingPqcStatus::Hybrid,
                negotiated_group: Some("X25519MLKEM768".into()),
                error: None,
            }
        } else {
            SiblingProbeResult {
                status: SiblingPqcStatus::Classical,
                negotiated_group: Some("x25519".into()),
                error: None,
            }
        }
    }
}

fn settings(limit: usize) -> DiscoverySettings {
    DiscoverySettings {
        limit,
        host_timeout: Duration::from_millis(200),
        network: Default::default(),
    }
}

fn resolver() -> MapResolver {
    MapResolver(HashMap::from([
        ("pq.example.com", vec![ip("2606:4700::1"), ip("8.8.8.1")]),
        ("api.example.com", vec![ip("8.8.8.2")]),
        ("slow.example.com", vec![ip("8.8.8.3")]),
        ("internal.example.com", vec![ip("10.0.0.5")]),
        ("empty.example.com", vec![]),
        ("mx.example.com", vec![ip("8.8.8.4")]),
    ]))
}

#[tokio::test]
async fn discovers_resolves_filters_and_probes_siblings() {
    let ct = names(&[
        "*.example.com",
        "pq.example.com",
        "slow.example.com",
        "internal.example.com",
        "empty.example.com",
        "gone.example.com",
        "www.example.com",
        "unrelated.org",
    ]);
    let mx = names(&["mx.example.com", "aspmx.l.google.com"]);
    let resolver = resolver();
    let prober = FakeProber::default();
    let services = DiscoveryServices {
        crtsh: &ct,
        certspotter: &NO_NAMES,
        mx: &mx,
        resolver: &resolver,
        prober: &prober,
    };
    let san = vec!["api.example.com".to_string(), "www.example.com".to_string()];

    let report = discover("WWW.example.com", &san, &settings(25), &services)
        .await
        .unwrap();

    assert_eq!(report.domain, "example.com");
    assert_eq!(report.port, 443);
    // example.com, pq, slow, internal, empty, gone, api, mx (www is the target).
    assert_eq!(report.candidates, 8);
    assert_eq!(
        report.unresolved, 3,
        "example.com, empty and gone do not resolve"
    );
    assert_eq!(report.blocked_private, 1);
    assert!(!report.truncated);
    assert_eq!(
        report
            .sources
            .iter()
            .map(|s| (s.source, s.outcome, s.names_found))
            .collect::<Vec<_>>(),
        [
            (
                DiscoverySource::CertificateTransparency,
                SourceOutcome::Ok,
                6
            ),
            (DiscoverySource::CertificateSan, SourceOutcome::Ok, 1),
            (DiscoverySource::Mx, SourceOutcome::Ok, 1),
        ]
    );
    let summary: Vec<_> = report
        .hosts
        .iter()
        .map(|h| {
            (
                h.hostname.as_str(),
                h.ip,
                h.pqc,
                h.negotiated_group.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            (
                "api.example.com",
                ip("8.8.8.2"),
                SiblingPqcStatus::Classical,
                Some("x25519")
            ),
            (
                "mx.example.com",
                ip("8.8.8.4"),
                SiblingPqcStatus::Classical,
                Some("x25519")
            ),
            (
                "pq.example.com",
                ip("8.8.8.1"),
                SiblingPqcStatus::Hybrid,
                Some("X25519MLKEM768")
            ),
            (
                "slow.example.com",
                ip("8.8.8.3"),
                SiblingPqcStatus::Unreachable,
                None
            ),
        ]
    );
    assert_eq!(report.hosts[0].sources, [DiscoverySource::CertificateSan]);
    assert!(
        prober
            .0
            .lock()
            .unwrap()
            .iter()
            .all(|(_, _, port)| *port == 443)
    );
}

#[tokio::test]
async fn unavailable_sources_degrade_and_limits_truncate() {
    let ct = failing();
    let mx = failing();
    let resolver = resolver();
    let prober = FakeProber::default();
    let services = DiscoveryServices {
        crtsh: &ct,
        certspotter: &ct,
        mx: &mx,
        resolver: &resolver,
        prober: &prober,
    };
    let san = vec![
        "api.example.com".into(),
        "pq.example.com".into(),
        "mx.example.com".into(),
    ];

    let report = discover("example.com", &san, &settings(1), &services)
        .await
        .unwrap();

    assert_eq!(report.sources[0].outcome, SourceOutcome::Unavailable);
    assert_eq!(report.sources[0].error_code.as_deref(), Some("http_error"));
    assert!(
        report
            .ct_providers
            .iter()
            .all(|p| p.outcome == SourceOutcome::Unavailable)
    );
    assert_eq!(report.sources[2].outcome, SourceOutcome::Unavailable);
    assert_eq!(report.hosts.len(), 1);
    assert!(report.truncated);
    assert_eq!(prober.0.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn ct_services_are_merged_and_one_failure_degrades_only_that_service() {
    let crtsh_down = failing();
    let spotter = names(&["pq.example.com", "api.example.com", "other.org"]);
    let crtsh = names(&["api.example.com", "mx.example.com"]);
    let mx = names(&[]);
    let resolver = resolver();
    let prober = FakeProber::default();

    let services = DiscoveryServices {
        crtsh: &crtsh_down,
        certspotter: &spotter,
        mx: &mx,
        resolver: &resolver,
        prober: &prober,
    };
    let report = discover("example.com", &[], &settings(5), &services)
        .await
        .unwrap();
    assert_eq!(report.sources[0].outcome, SourceOutcome::Ok);
    assert_eq!(report.sources[0].names_found, 2);
    assert_eq!(report.sources[0].error_code, None);
    assert_eq!(
        report
            .ct_providers
            .iter()
            .map(|p| (
                p.provider,
                p.outcome,
                p.names_found,
                p.error_code.as_deref()
            ))
            .collect::<Vec<_>>(),
        [
            (
                CtProvider::CrtSh,
                SourceOutcome::Unavailable,
                0,
                Some("http_error")
            ),
            (CtProvider::CertSpotter, SourceOutcome::Ok, 2, None),
        ]
    );

    let services = DiscoveryServices {
        crtsh: &crtsh,
        certspotter: &spotter,
        mx: &mx,
        resolver: &resolver,
        prober: &prober,
    };
    let report = discover("example.com", &[], &settings(5), &services)
        .await
        .unwrap();
    assert_eq!(report.sources[0].names_found, 3, "api is counted once");
    assert_eq!(report.ct_providers[0].names_found, 2);
    assert_eq!(report.ct_providers[1].names_found, 2);
    assert_eq!(
        report
            .hosts
            .iter()
            .map(|h| h.hostname.as_str())
            .collect::<Vec<_>>(),
        ["api.example.com", "mx.example.com", "pq.example.com"]
    );
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["ct_providers"][0]["provider"], "crtsh");
    assert_eq!(json["ct_providers"][1]["provider"], "certspotter");
    assert_eq!(CtProvider::CrtSh.label(), "ct_crtsh");
    assert_eq!(CtProvider::CertSpotter.label(), "ct_certspotter");
}

#[tokio::test]
async fn resolution_budget_bounds_lookups_for_huge_ct_results() {
    let many: Vec<String> = (0..20).map(|i| format!("h{i}.example.com")).collect();
    let ct = StaticNames(Ok(many));
    let mx = names(&[]);
    let resolver = MapResolver(HashMap::new());
    let prober = FakeProber::default();
    let services = DiscoveryServices {
        crtsh: &ct,
        certspotter: &NO_NAMES,
        mx: &mx,
        resolver: &resolver,
        prober: &prober,
    };

    let report = discover("example.com", &[], &settings(2), &services)
        .await
        .unwrap();

    assert_eq!(report.candidates, 20);
    assert_eq!(report.unresolved, 8, "only limit x 4 names are resolved");
    assert!(report.truncated);
    assert!(report.hosts.is_empty());
}

#[tokio::test]
async fn ip_and_single_label_targets_have_no_siblings() {
    let ct = names(&[]);
    let resolver = MapResolver(HashMap::new());
    let prober = FakeProber::default();
    let services = DiscoveryServices {
        crtsh: &ct,
        certspotter: &NO_NAMES,
        mx: &ct,
        resolver: &resolver,
        prober: &prober,
    };
    assert!(
        discover("8.8.8.1", &[], &settings(5), &services)
            .await
            .is_none()
    );
    assert!(
        discover("localhost", &[], &settings(5), &services)
            .await
            .is_none()
    );
}

#[test]
fn address_policy_honours_private_rules_and_address_family() {
    let mut s = settings(5);
    let mixed = [ip("10.0.0.1"), ip("2606:4700::7"), ip("9.9.9.9")];
    assert_eq!(s.pick_address(&mixed), Some(ip("9.9.9.9")));
    s.network.ipv6_only = true;
    assert_eq!(s.pick_address(&mixed), Some(ip("2606:4700::7")));
    s.network.ipv6_only = false;
    s.network.ipv4_only = true;
    assert_eq!(s.pick_address(&[ip("2606:4700::7")]), None);
    // A public IPv6-only name under -4 is unresolved, not private/reserved.
    assert!(matches!(
        s.resolution(&[ip("2606:4700::7")]),
        Resolution::Unresolved
    ));
    assert!(matches!(s.resolution(&[]), Resolution::Unresolved));
    assert!(matches!(
        s.resolution(&[ip("10.0.0.1"), ip("2606:4700::7")]),
        Resolution::Blocked
    ));
    assert!(matches!(
        s.resolution(&[ip("9.9.9.9")]),
        Resolution::Usable(_)
    ));
    s.network.ipv4_only = false;
    assert_eq!(s.pick_address(&[ip("10.0.0.1")]), None);
    s.network.allow_private = true;
    assert_eq!(s.pick_address(&[ip("10.0.0.1")]), Some(ip("10.0.0.1")));
}

#[test]
fn limits_settings_and_labels() {
    assert_eq!(effective_limit(0), DEFAULT_DISCOVER_LIMIT);
    assert_eq!(effective_limit(3), 3);
    assert_eq!(effective_limit(10_000), MAX_DISCOVER_LIMIT);

    let mut request = ScanRequest::default();
    assert!(DiscoverySettings::from_request(&request).is_none());
    request.scan.scope.discover_hosts = true;
    request.network.resolvers = vec!["1.1.1.1".to_string()];
    let s = DiscoverySettings::from_request(&request).unwrap();
    assert_eq!(s.limit, DEFAULT_DISCOVER_LIMIT);
    assert_eq!(s.host_timeout, DEFAULT_HOST_TIMEOUT);
    assert_eq!(s.network.resolvers, ["1.1.1.1"]);

    let labels: Vec<_> = [
        DiscoverySource::CertificateTransparency,
        DiscoverySource::Mx,
        DiscoverySource::CertificateSan,
    ]
    .iter()
    .map(|s| s.label())
    .collect();
    assert_eq!(labels, ["ct", "mx", "san"]);
    let statuses: Vec<_> = [
        SiblingPqcStatus::Hybrid,
        SiblingPqcStatus::Classical,
        SiblingPqcStatus::Unreachable,
        SiblingPqcStatus::Unknown,
        SiblingPqcStatus::Error,
    ]
    .iter()
    .map(|s| s.label())
    .collect();
    assert_eq!(statuses, ["yes", "no", "unreachable", "unknown", "error"]);
}

#[tokio::test]
async fn attach_stores_the_report_and_serializes_snake_case() {
    let ct = names(&["pq.example.com"]);
    let mx = names(&[]);
    let resolver = resolver();
    let prober = FakeProber::default();
    let services = DiscoveryServices {
        crtsh: &ct,
        certspotter: &NO_NAMES,
        mx: &mx,
        resolver: &resolver,
        prober: &prober,
    };
    let results = ScanResults {
        certificate_chain: Some(crate::scanner::CertificateAnalysisResult {
            sct_delivery: None,
            chain: crate::certificates::parser::CertificateChain {
                certificates: vec![crate::certificates::parser::CertificateInfo {
                    san: vec!["api.example.com".to_string()],
                    ..Default::default()
                }],
                chain_length: 1,
                chain_size_bytes: 0,
            },
            validation: crate::certificates::validator::ValidationResult {
                verified_path: None,
                valid: true,
                issues: Vec::new(),
                trust_chain_valid: true,
                hostname_match: true,
                not_expired: true,
                signature_valid: true,
                trusted_ca: None,
                platform_trust: None,
            },
            revocation: None,
        }),
        ..Default::default()
    };

    let results = attach(
        Some(settings(5)),
        Some("www.example.com:443"),
        results,
        &services,
    )
    .await;

    let report = results.host_discovery.as_ref().unwrap();
    assert_eq!(report.hosts.len(), 2);
    let json = serde_json::to_value(&results).unwrap();
    assert_eq!(json["host_discovery"]["hosts"][1]["pqc"], "hybrid");
    assert_eq!(
        json["host_discovery"]["sources"][0]["source"],
        "certificate_transparency"
    );
    assert!(
        serde_json::to_value(ScanResults::default())
            .unwrap()
            .get("host_discovery")
            .is_none()
    );
}

#[tokio::test]
async fn attach_without_settings_or_dns_target_leaves_results_alone() {
    let ct = names(&[]);
    let resolver = MapResolver(HashMap::new());
    let prober = FakeProber::default();
    let services = DiscoveryServices {
        crtsh: &ct,
        certspotter: &NO_NAMES,
        mx: &ct,
        resolver: &resolver,
        prober: &prober,
    };

    let untouched = attach(None, Some("example.com"), ScanResults::default(), &services).await;
    assert!(untouched.host_discovery.is_none());
    assert!(untouched.scan_metadata.human_warnings.is_empty());

    let skipped = attach(Some(settings(5)), None, ScanResults::default(), &services).await;
    assert!(skipped.host_discovery.is_none());
    assert_eq!(skipped.scan_metadata.human_warnings.len(), 1);

    let default_wiring = attach_default(
        Some(settings(5)),
        Some("192.0.2.1:443"),
        ScanResults::default(),
    )
    .await;
    assert!(default_wiring.host_discovery.is_none());
    assert!(
        attach_default(None, None, ScanResults::default())
            .await
            .host_discovery
            .is_none()
    );
}

#[derive(Clone)]
struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn emits_structured_events_without_hostnames() {
    let logs = Arc::new(Mutex::new(Vec::new()));
    let writer_logs = Arc::clone(&logs);
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || LogWriter(Arc::clone(&writer_logs)))
        .finish();
    let _guard = crate::test_tracing::set_subscriber(subscriber);

    let ct = failing();
    let mx = names(&[]);
    let resolver = resolver();
    let prober = FakeProber::default();
    let services = DiscoveryServices {
        crtsh: &ct,
        certspotter: &ct,
        mx: &mx,
        resolver: &resolver,
        prober: &prober,
    };
    let san = vec!["pq.example.com".to_string()];
    let _ = attach(
        Some(settings(5)),
        Some("secret-target.example.com"),
        ScanResults::default(),
        &services,
    )
    .await;
    let _ = attach(
        Some(settings(5)),
        Some("192.0.2.1"),
        ScanResults::default(),
        &services,
    )
    .await;
    let _ = discover("example.com", &san, &settings(5), &services).await;

    let output = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
    for event in [
        EVENT_STARTED,
        EVENT_SOURCE_FAILED,
        EVENT_FINISHED,
        EVENT_SKIPPED,
        EVENT_CT_PROVIDER_FAILED,
    ] {
        assert!(output.contains(event), "missing {event}: {output}");
    }
    assert!(output.contains("\"level\":\"WARN\""));
    assert!(output.contains("\"error_code\":\"http_error\""));
    assert!(
        !output.contains("secret-target"),
        "hostnames are not logged"
    );
}

#[tokio::test]
async fn an_unprobeable_sibling_reports_its_error_cause_in_json() {
    let ct = names(&["bad.example.com"]);
    let mx = names(&[]);
    let resolver = MapResolver(HashMap::from([("bad.example.com", vec![ip("8.8.8.9")])]));
    let prober = FakeProber::default();
    let services = DiscoveryServices {
        crtsh: &ct,
        certspotter: &NO_NAMES,
        mx: &mx,
        resolver: &resolver,
        prober: &prober,
    };
    let report = discover("example.com", &[], &settings(5), &services)
        .await
        .unwrap();
    assert_eq!(report.hosts[0].pqc, SiblingPqcStatus::Error);
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["hosts"][0]["pqc"], "error");
    assert_eq!(json["hosts"][0]["error"], "Invalid target hostname");
    // Reports stored before the field existed still load.
    let mut legacy = json.clone();
    legacy["hosts"][0].as_object_mut().unwrap().remove("error");
    let loaded: HostDiscoveryReport = serde_json::from_value(legacy).unwrap();
    assert_eq!(loaded.hosts[0].error, None);
}
