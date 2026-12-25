// Mail transport security for `--mx` scans: MTA-STS (RFC 8461), TLS-RPT
// (RFC 8460) and DANE for SMTP (RFC 7672).

pub mod dane;
pub mod dns;
pub mod mta_sts;
mod render;
#[cfg(test)]
pub(crate) mod test_dns;

pub use dane::{DaneMxReport, DaneStatus};
pub use dns::{HickoryMailDns, MailDnsSource};
pub use mta_sts::{HttpsPolicyFetcher, MtaStsReport, MtaStsStatus, PolicyFetcher, TlsRptReport};
pub use render::render_mail_security;

use crate::Result;
use crate::scanner::ScanResults;
use crate::utils::mx::MxRecord;
use serde::{Deserialize, Serialize};
use std::time::Instant;

const ASSESSMENT_COMPLETED: &str = "mail_security.assessment.completed";

/// MTA-STS, TLS-RPT and per-MX DANE results for one mail domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailSecurityReport {
    pub domain: String,
    /// Port the MX hosts were scanned on. DANE looks up `_<port>._tcp.<mx>`
    /// (RFC 6698 §3); the MTA-STS certificate check covers port 25 only.
    #[serde(default = "smtp_relay_port")]
    pub port: u16,
    pub mta_sts: MtaStsReport,
    pub tls_rpt: TlsRptReport,
    /// DNSSEC status of the domain's MX RRset; DANE applies only when it is
    /// secure (RFC 7672 §2.2.1).
    pub mx_dnssec: String,
    /// One entry per MX host, in MX priority order.
    pub dane: Vec<DaneMxReport>,
}

/// SMTP relay port: MTA-STS (RFC 8461) and DANE for SMTP (RFC 7672) govern
/// MX delivery on it.
pub const SMTP_RELAY_PORT: u16 = 25;

fn smtp_relay_port() -> u16 {
    SMTP_RELAY_PORT
}

/// DER certificate chain (leaf first) the MX scan retrieved, if any.
fn presented_chain(result: &Result<ScanResults>) -> Option<Vec<Vec<u8>>> {
    let analysis = result.as_ref().ok()?.certificate_chain.as_ref()?;
    let chain: Vec<Vec<u8>> = analysis
        .chain
        .certificates
        .iter()
        .map(|cert| cert.der_bytes.clone())
        .filter(|der| !der.is_empty())
        .collect();
    (!chain.is_empty()).then_some(chain)
}

/// Whether the port 25 certificate validated (trusted, name match, dates);
/// `None` when it was not retrieved or another port was scanned, since
/// MTA-STS says nothing about other ports' certificates.
fn certificate_valid(result: &Result<ScanResults>, port: u16) -> Option<bool> {
    if port != SMTP_RELAY_PORT {
        return None;
    }
    let analysis = result.as_ref().ok()?.certificate_chain.as_ref()?;
    Some(analysis.validation.valid)
}

/// Assess MTA-STS, TLS-RPT and DANE for `domain` and its MX hosts scanned
/// on `port`.
pub async fn assess(
    dns: &dyn MailDnsSource,
    fetcher: &dyn PolicyFetcher,
    domain: &str,
    port: u16,
    results: &[(MxRecord, Result<ScanResults>)],
    network: &crate::application::scan_request::ScanRequestNetwork,
) -> MailSecurityReport {
    let started = Instant::now();
    // A root dot or upper case in `--mx` would end up in the policy URL and
    // its Host header (`mta-sts.Example.com.`), which servers redirect.
    let domain = &mta_sts::normalize(domain);
    let mx_hosts: Vec<(String, Option<bool>)> = results
        .iter()
        .map(|(record, result)| (record.hostname.clone(), certificate_valid(result, port)))
        .collect();
    let mta_sts = mta_sts::assess_mta_sts(dns, fetcher, domain, port, &mx_hosts, network).await;
    let tls_rpt = mta_sts::assess_tls_rpt(dns, domain).await;
    let mx_dnssec = dns.mx_dnssec(domain).await;
    let mut dane = Vec::with_capacity(results.len());
    for (record, result) in results {
        let chain = presented_chain(result);
        let mut report =
            dane::assess_mx(dns, domain, &record.hostname, port, chain.as_deref()).await;
        dane::apply_mx_dnssec(&mut report, mx_dnssec);
        dane.push(report);
    }
    let (mx_hosts, duration_ms) = (results.len(), started.elapsed().as_millis() as u64);
    #[rustfmt::skip]
    tracing::info!(event_name = ASSESSMENT_COMPLETED, mx_hosts, duration_ms, outcome = "completed", "Mail transport security assessed");
    MailSecurityReport {
        domain: domain.to_string(),
        port,
        mta_sts,
        tls_rpt,
        mx_dnssec: mx_dnssec.label().to_string(),
        dane,
    }
}

/// Assess with the scan's resolver configuration (`--resolvers` or system)
/// and the HTTPS policy fetcher.
pub async fn assess_with_resolvers(
    domain: &str,
    port: u16,
    results: &[(MxRecord, Result<ScanResults>)],
    network: &crate::application::scan_request::ScanRequestNetwork,
) -> Result<MailSecurityReport> {
    let dns = HickoryMailDns::from_resolvers(&network.resolvers)?;
    let fetcher = HttpsPolicyFetcher::default();
    Ok(assess(&dns, &fetcher, domain, port, results, network).await)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificates::parser::{CertificateChain, CertificateInfo};
    use crate::certificates::validator::ValidationResult;
    use crate::mail_security::mta_sts::FetchedPolicy;
    use crate::mail_security::test_dns::{FakeZone, serve_fake_dns};
    use crate::scanner::CertificateAnalysisResult;

    fn record(priority: u16, hostname: &str) -> MxRecord {
        MxRecord {
            priority,
            hostname: hostname.to_string(),
        }
    }

    fn scanned(der: Vec<Vec<u8>>, valid: bool) -> Result<ScanResults> {
        let certificates = der
            .into_iter()
            .map(|der_bytes| CertificateInfo {
                der_bytes,
                ..Default::default()
            })
            .collect();
        Ok(ScanResults {
            certificate_chain: Some(CertificateAnalysisResult {
                sct_delivery: None,
                chain: CertificateChain {
                    certificates,
                    chain_length: 1,
                    chain_size_bytes: 0,
                },
                validation: ValidationResult {
                    verified_path: None,
                    valid,
                    issues: Vec::new(),
                    trust_chain_valid: valid,
                    hostname_match: valid,
                    not_expired: valid,
                    signature_valid: valid,
                    trusted_ca: None,
                    platform_trust: None,
                },
                revocation: None,
            }),
            ..Default::default()
        })
    }

    #[test]
    fn chain_and_validity_come_from_the_mx_scan() {
        let ok = scanned(vec![vec![1], vec![], vec![2]], true);
        assert_eq!(presented_chain(&ok), Some(vec![vec![1], vec![2]]));
        assert_eq!(certificate_valid(&ok, 25), Some(true));
        // MTA-STS validates the port 25 certificate only.
        assert_eq!(certificate_valid(&ok, 587), None);
        assert_eq!(presented_chain(&scanned(vec![vec![]], false)), None);
        let bare: Result<ScanResults> = Ok(ScanResults::default());
        assert_eq!(presented_chain(&bare), None);
        assert_eq!(certificate_valid(&bare, 25), None);
        let failed: Result<ScanResults> = Err(crate::TlsError::Other("x".into()));
        assert_eq!(certificate_valid(&failed, 25), None);
    }

    #[tokio::test]
    async fn full_assessment_over_fake_dns_and_fetcher() {
        let leaf = rcgen::generate_simple_self_signed(vec!["mx1.example.test".to_string()])
            .unwrap()
            .cert
            .der()
            .to_vec();
        let mut zone = FakeZone::default();
        zone.txt("_mta-sts.example.test", &["v=STSv1; id=1"]);
        zone.txt(
            "_smtp._tls.example.test",
            &["v=TLSRPTv1; rua=mailto:r@example.test"],
        );
        zone.a("mta-sts.example.test", "93.184.215.14");
        zone.tlsa("_25._tcp.mx1.example.test", 3, 1, 1, vec![0; 32]);
        let (port, server) = serve_fake_dns(zone).await;
        let resolver = crate::mail_security::test_dns::resolver_for_port(port);
        let dns = HickoryMailDns::new(resolver.clone(), resolver);
        let fetcher = mta_sts::tests::FakeFetcher::new(Ok(FetchedPolicy {
            body: "version: STSv1\nmode: enforce\nmx: *.example.test\nmax_age: 86400\n".into(),
            content_type: Some("text/plain".into()),
        }));
        let results = vec![
            (record(10, "mx1.example.test"), scanned(vec![leaf], true)),
            (
                record(20, "mx2.example.test"),
                Err(crate::TlsError::Other("down".into())),
            ),
        ];
        let report = assess(
            &dns,
            &fetcher,
            "example.test",
            25,
            &results,
            &Default::default(),
        )
        .await;
        server.abort();

        assert_eq!(report.domain, "example.test");
        assert_eq!(report.port, 25);
        assert_eq!(
            report.mta_sts.status,
            MtaStsStatus::Valid,
            "{:?}",
            report.mta_sts
        );
        assert!(report.tls_rpt.published);
        assert_eq!(report.dane.len(), 2);
        // The fake server sends no DNSSEC proofs, so DANE is indeterminate.
        assert_eq!(report.dane[0].status, DaneStatus::Indeterminate);
        assert_eq!(report.dane[1].status, DaneStatus::NotPublished);
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["mta_sts"]["status"], "valid");
        assert_eq!(json["dane"][0]["records"][0]["usage_name"], "DANE-EE");
    }

    #[tokio::test]
    async fn another_port_uses_its_own_tlsa_name_and_skips_the_mta_sts_certificate_check() {
        // `_25._tcp` TLSA records describe the relay certificate; the
        // submission port's certificate must not be matched against them.
        let leaf = rcgen::generate_simple_self_signed(vec!["mx1.example.test".to_string()])
            .unwrap()
            .cert
            .der()
            .to_vec();
        let mut zone = FakeZone::default();
        zone.txt("_mta-sts.example.test", &["v=STSv1; id=1"]);
        zone.a("mta-sts.example.test", "93.184.215.14");
        zone.tlsa("_25._tcp.mx1.example.test", 3, 1, 1, vec![0; 32]);
        let (port, server) = serve_fake_dns(zone).await;
        let resolver = crate::mail_security::test_dns::resolver_for_port(port);
        let dns = HickoryMailDns::new(resolver.clone(), resolver);
        let fetcher = mta_sts::tests::FakeFetcher::new(Ok(FetchedPolicy {
            body: "version: STSv1\nmode: enforce\nmx: *.example.test\nmax_age: 86400\n".into(),
            content_type: Some("text/plain".into()),
        }));
        let results = vec![(record(10, "mx1.example.test"), scanned(vec![leaf], false))];
        let report = assess(
            &dns,
            &fetcher,
            "example.test",
            587,
            &results,
            &Default::default(),
        )
        .await;
        server.abort();

        assert_eq!(report.port, 587);
        assert_eq!(report.dane[0].tlsa_name, "_587._tcp.mx1.example.test");
        assert_eq!(report.dane[0].status, DaneStatus::NotPublished);
        assert_eq!(report.mta_sts.status, MtaStsStatus::Valid);
        assert_eq!(report.mta_sts.mx_coverage[0].certificate_valid, None);
        assert_eq!(
            report.mta_sts.warnings,
            ["mx_certificates_not_checked: port 587"]
        );
    }

    #[test]
    fn reports_without_a_port_default_to_smtp_relay() {
        let report = MailSecurityReport {
            domain: "example.test".into(),
            port: 587,
            mta_sts: MtaStsReport {
                status: MtaStsStatus::NotPublished,
                txt_record: None,
                id: None,
                policy_url: String::new(),
                policy: None,
                mx_coverage: Vec::new(),
                errors: Vec::new(),
                warnings: Vec::new(),
            },
            tls_rpt: TlsRptReport {
                published: false,
                record: None,
                rua: Vec::new(),
                errors: Vec::new(),
            },
            mx_dnssec: "insecure".into(),
            dane: Vec::new(),
        };
        let mut json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["port"], 587);
        json.as_object_mut().unwrap().remove("port");
        let older: MailSecurityReport = serde_json::from_value(json).unwrap();
        assert_eq!(older.port, SMTP_RELAY_PORT);
    }

    #[tokio::test]
    async fn the_domain_is_normalized_before_building_names_and_the_policy_url() {
        let mut zone = FakeZone::default();
        zone.txt("_mta-sts.example.test", &["v=STSv1; id=1"]);
        zone.a("mta-sts.example.test", "93.184.215.14");
        let (port, server) = serve_fake_dns(zone).await;
        let resolver = crate::mail_security::test_dns::resolver_for_port(port);
        let dns = HickoryMailDns::new(resolver.clone(), resolver);
        let fetcher = mta_sts::tests::FakeFetcher::new(Ok(FetchedPolicy {
            body: "version: STSv1\nmode: none\nmax_age: 86400\n".into(),
            content_type: Some("text/plain".into()),
        }));
        let report = assess(
            &dns,
            &fetcher,
            "Example.TEST.",
            25,
            &[],
            &Default::default(),
        )
        .await;
        server.abort();
        assert_eq!(report.domain, "example.test");
        assert_eq!(
            report.mta_sts.policy_url,
            "https://mta-sts.example.test/.well-known/mta-sts.txt"
        );
        assert_eq!(report.mta_sts.status, MtaStsStatus::Valid);
        assert_eq!(fetcher.calls.lock().unwrap()[0].0, "mta-sts.example.test");
    }

    fn resolver_network(
        resolvers: Vec<String>,
    ) -> crate::application::scan_request::ScanRequestNetwork {
        crate::application::scan_request::ScanRequestNetwork {
            resolvers,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn assess_with_resolvers_uses_the_configured_servers() {
        let (port, server) = serve_fake_dns(FakeZone::default()).await;
        // A garbage datagram is ignored and the server keeps answering.
        let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        probe.send_to(b"junk", ("127.0.0.1", port)).await.unwrap();
        let resolvers = vec![format!("127.0.0.1:{port}")];
        let report = assess_with_resolvers("example.test", 25, &[], &resolver_network(resolvers))
            .await
            .unwrap();
        server.abort();
        assert_eq!(report.mta_sts.status, MtaStsStatus::NotPublished);
        assert!(!report.tls_rpt.published);
        assert!(
            assess_with_resolvers(
                "example.test",
                25,
                &[],
                &resolver_network(vec!["bad".to_string()])
            )
            .await
            .is_err()
        );
    }
}
