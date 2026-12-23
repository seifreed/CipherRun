// Production collaborators for sibling-host discovery: MX names, DNS
// resolution and the quick OpenSSL post-quantum group check.

use std::net::IpAddr;

use async_trait::async_trait;

use super::{HostResolver, NameSource, SiblingPqcStatus, SiblingProbeResult, SiblingProber};
use crate::Result;
use crate::protocols::groups::{GroupProbeOutcome, GroupTester};
use crate::utils::network::Target;

/// Hybrid groups offered one at a time, most widely deployed first.
const HYBRID_GROUPS: &[&str] = &["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"];
/// Classical groups tried when no hybrid group is accepted, to confirm the
/// host answers TLS and report the group it accepts.
const CLASSICAL_GROUPS: &[(&str, &str)] = &[
    ("x25519", "X25519"),
    ("secp256r1 (P-256)", "P-256"),
    ("secp384r1 (P-384)", "P-384"),
];

/// MX hosts of the domain (only those under the domain survive scoping).
pub struct MxNameSource {
    resolvers: Vec<String>,
}

impl MxNameSource {
    pub fn new(resolvers: Vec<String>) -> Self {
        Self { resolvers }
    }
}

#[async_trait]
impl NameSource for MxNameSource {
    async fn names(&self, domain: &str) -> Result<Vec<String>> {
        let tester =
            crate::utils::mx::MxTester::with_resolvers(domain.to_string(), self.resolvers.clone());
        Ok(mx_hostnames(tester.query_mx_records().await?))
    }
}

fn mx_hostnames(records: Vec<crate::utils::mx::MxRecord>) -> Vec<String> {
    records.into_iter().map(|record| record.hostname).collect()
}

/// Resolves with the scan's custom resolvers when given, else the system
/// resolver. Address policy is applied by the caller, per address.
pub struct DnsHostResolver {
    resolvers: Vec<String>,
}

impl DnsHostResolver {
    pub fn new(resolvers: Vec<String>) -> Self {
        Self { resolvers }
    }
}

#[async_trait]
impl HostResolver for DnsHostResolver {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        if self.resolvers.is_empty() {
            return crate::utils::network::resolve_hostname_unsafe(host).await;
        }
        crate::utils::custom_resolvers::CustomResolver::new(self.resolvers.clone())?
            .resolve(host)
            .await
    }
}

/// Probes a single named group on a host.
#[async_trait]
pub(crate) trait GroupProbe: Send + Sync {
    async fn probe_group(&self, openssl_name: &str) -> GroupProbeOutcome;
}

#[async_trait]
impl GroupProbe for GroupTester {
    async fn probe_group(&self, openssl_name: &str) -> GroupProbeOutcome {
        GroupTester::probe_group(self, openssl_name).await
    }
}

/// Offer each hybrid group alone; the first accepted one is the result. With
/// none accepted, try classical groups to tell "classical" from "unreachable".
pub(crate) async fn classify(probe: &dyn GroupProbe) -> SiblingProbeResult {
    let mut answered = false;
    let mut hybrid_unprobeable = false;
    for group in HYBRID_GROUPS {
        match probe.probe_group(group).await {
            GroupProbeOutcome::Supported => return result(SiblingPqcStatus::Hybrid, Some(group)),
            GroupProbeOutcome::NotSupported => answered = true,
            GroupProbeOutcome::Unprobeable => hybrid_unprobeable = true,
            GroupProbeOutcome::Inconclusive => {}
        }
    }
    let not_hybrid = if hybrid_unprobeable {
        SiblingPqcStatus::Unknown
    } else {
        SiblingPqcStatus::Classical
    };
    for (name, openssl_name) in CLASSICAL_GROUPS {
        match probe.probe_group(openssl_name).await {
            GroupProbeOutcome::Supported => return result(not_hybrid, Some(name)),
            GroupProbeOutcome::NotSupported => answered = true,
            GroupProbeOutcome::Unprobeable | GroupProbeOutcome::Inconclusive => {}
        }
    }
    result(
        if answered {
            not_hybrid
        } else {
            SiblingPqcStatus::Unreachable
        },
        None,
    )
}

/// Escapes control characters (a discovered name is untrusted text) and keeps
/// everything else readable.
fn escape_controls(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

fn result(status: SiblingPqcStatus, group: Option<&str>) -> SiblingProbeResult {
    SiblingProbeResult {
        status,
        negotiated_group: group.map(str::to_string),
        error: None,
    }
}

/// Quick check through the same OpenSSL group probe as `--show-groups`.
pub struct OpenSslSiblingProber;

#[async_trait]
impl SiblingProber for OpenSslSiblingProber {
    async fn probe(&self, host: &str, ip: IpAddr, port: u16) -> SiblingProbeResult {
        match Target::with_ips(host.to_string(), port, vec![ip]) {
            Ok(target) => classify(&GroupTester::new(target)).await,
            Err(error) => {
                #[rustfmt::skip]
                tracing::warn!(event_name = "pqc.host_discovery.probe_target_invalid", host = %host.escape_debug(), ip = %ip, error = %error, "Sibling host is not a valid scan target");
                SiblingProbeResult {
                    status: SiblingPqcStatus::Error,
                    negotiated_group: None,
                    error: Some(escape_controls(&error.to_string())),
                }
            }
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct ScriptedProbe(HashMap<&'static str, GroupProbeOutcome>);

    #[async_trait]
    impl GroupProbe for ScriptedProbe {
        async fn probe_group(&self, openssl_name: &str) -> GroupProbeOutcome {
            self.0
                .get(openssl_name)
                .copied()
                .unwrap_or(GroupProbeOutcome::Inconclusive)
        }
    }

    fn probe(outcomes: &[(&'static str, GroupProbeOutcome)]) -> ScriptedProbe {
        ScriptedProbe(outcomes.iter().copied().collect())
    }

    #[tokio::test]
    async fn first_accepted_hybrid_group_wins() {
        let scripted = probe(&[
            ("X25519MLKEM768", GroupProbeOutcome::NotSupported),
            ("SecP256r1MLKEM768", GroupProbeOutcome::Supported),
        ]);
        let outcome = classify(&scripted).await;
        assert_eq!(outcome.status, SiblingPqcStatus::Hybrid);
        assert_eq!(
            outcome.negotiated_group.as_deref(),
            Some("SecP256r1MLKEM768")
        );
    }

    #[tokio::test]
    async fn classical_host_reports_the_accepted_classical_group() {
        let scripted = probe(&[
            ("X25519MLKEM768", GroupProbeOutcome::NotSupported),
            ("SecP256r1MLKEM768", GroupProbeOutcome::NotSupported),
            ("SecP384r1MLKEM1024", GroupProbeOutcome::NotSupported),
            ("X25519", GroupProbeOutcome::NotSupported),
            ("P-256", GroupProbeOutcome::Supported),
        ]);
        let outcome = classify(&scripted).await;
        assert_eq!(outcome.status, SiblingPqcStatus::Classical);
        assert_eq!(
            outcome.negotiated_group.as_deref(),
            Some("secp256r1 (P-256)")
        );
    }

    #[tokio::test]
    async fn refusals_without_an_accepted_group_are_classical_and_silence_is_unreachable() {
        let refused = probe(&[("X25519MLKEM768", GroupProbeOutcome::NotSupported)]);
        assert_eq!(
            classify(&refused).await,
            result(SiblingPqcStatus::Classical, None)
        );

        let classical_refusal = probe(&[("P-384", GroupProbeOutcome::NotSupported)]);
        assert_eq!(
            classify(&classical_refusal).await.status,
            SiblingPqcStatus::Classical
        );

        let silent = probe(&[("X25519", GroupProbeOutcome::Unprobeable)]);
        assert_eq!(
            classify(&silent).await,
            result(SiblingPqcStatus::Unreachable, None)
        );
    }

    #[tokio::test]
    async fn hybrid_groups_missing_locally_make_the_verdict_unknown() {
        let scripted = probe(&[
            ("X25519MLKEM768", GroupProbeOutcome::Unprobeable),
            ("X25519", GroupProbeOutcome::Supported),
        ]);
        let outcome = classify(&scripted).await;
        assert_eq!(outcome.status, SiblingPqcStatus::Unknown);
        assert_eq!(outcome.negotiated_group.as_deref(), Some("x25519"));
    }

    #[tokio::test]
    async fn openssl_prober_reports_a_closed_port_as_unreachable() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let outcome = OpenSslSiblingProber
            .probe("localhost.example", "127.0.0.1".parse().unwrap(), port)
            .await;
        assert_eq!(outcome.status, SiblingPqcStatus::Unreachable);

        let (logs, _guard) = crate::test_tracing::capture_json_logs();
        let invalid = OpenSslSiblingProber
            .probe("bad host", "127.0.0.1".parse().unwrap(), port)
            .await;
        // An invalid name is an input error, not an unreachable host.
        assert_eq!(invalid.status, SiblingPqcStatus::Error);
        let cause = invalid
            .error
            .expect("the cause is reported with the result");
        assert!(cause.contains("forbidden character: ' '"), "{cause}");
        assert_eq!(escape_controls("a\nb\u{1b}c d"), "a\\nb\\u{1b}c d");
        assert_eq!(SiblingPqcStatus::Error.label(), "error");
        let logged = String::from_utf8_lossy(&logs.lock().unwrap()).into_owned();
        assert!(
            logged.lines().any(
                |line| line.contains("pqc.host_discovery.probe_target_invalid")
                    && line.contains("\"level\":\"WARN\"")
                    && line.contains("bad host")
            ),
            "the cause must be logged: {logged}"
        );
    }

    #[tokio::test]
    async fn dns_resolver_uses_system_or_custom_resolvers() {
        let system = DnsHostResolver::new(Vec::new());
        assert_eq!(
            system.resolve("192.0.2.10").await.unwrap(),
            ["192.0.2.10".parse::<IpAddr>().unwrap()]
        );

        let custom = DnsHostResolver::new(vec!["not a resolver".to_string()]);
        assert!(custom.resolve("example.com").await.is_err());
    }

    #[test]
    fn mx_records_map_to_their_hostnames() {
        let records = vec![crate::utils::mx::MxRecord {
            priority: 10,
            hostname: "mx.example.com".to_string(),
        }];
        assert_eq!(mx_hostnames(records), ["mx.example.com"]);
    }

    #[tokio::test]
    async fn mx_source_rejects_invalid_domains_before_lookup() {
        let source = MxNameSource::new(vec!["not a resolver".to_string()]);
        assert!(source.names("bad domain").await.is_err());
    }
}
