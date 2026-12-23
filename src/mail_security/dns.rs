// DNS lookups for mail transport security: TXT (MTA-STS, TLS-RPT), address
// records, and TLSA records with their DNSSEC validation status.

use crate::certificates::parser::extraction::escape_control_chars;
use crate::pqc::dnssec::DnssecValidation;
use crate::pqc::dnssec_resolver::{fqdn, reconcile_with_root, validation_from_result};
use async_trait::async_trait;
use hickory_resolver::TokioResolver;
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
use std::net::IpAddr;
use std::time::Duration;
use tokio::sync::OnceCell;

/// Upper bound for one DNSSEC-validating lookup, which walks from the root.
const VALIDATION_TIMEOUT: Duration = Duration::from_secs(15);
const ADDRESS_LOOKUP_FAILED: &str = "mail_security.dns.address_lookup_failed";

/// One TLSA record (RFC 6698): certificate usage, selector, matching type
/// and the certificate association data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsaRecord {
    pub usage: u8,
    pub selector: u8,
    pub matching_type: u8,
    pub data: Vec<u8>,
}

/// The TLSA RRset of one name and whether it validated under DNSSEC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsaAnswer {
    pub records: Vec<TlsaRecord>,
    /// DNSSEC status of the RRset; `Indeterminate` when there are no records
    /// or the resolver does not pass DNSSEC data.
    pub dnssec: DnssecValidation,
}

/// The DNS queries the mail transport checks need. Errors are stable error
/// codes, never resolver messages.
#[async_trait]
pub trait MailDnsSource: Send + Sync {
    /// TXT records of `name`, each with its character-strings concatenated.
    async fn txt(&self, name: &str) -> Result<Vec<String>, String>;
    /// IPv4 and IPv6 addresses of `name`.
    async fn addresses(&self, name: &str) -> Result<Vec<IpAddr>, String>;
    /// DNSSEC status of the address records of `name`.
    async fn address_dnssec(&self, name: &str) -> DnssecValidation;
    /// TLSA records of `name` (e.g. `_25._tcp.mx.example.com`).
    async fn tlsa(&self, name: &str) -> Result<TlsaAnswer, String>;
    /// DNSSEC status of the MX RRset of `domain` (RFC 7672 §2.2.1).
    async fn mx_dnssec(&self, domain: &str) -> DnssecValidation;
}

/// [`MailDnsSource`] over the scan's resolver configuration: a plain
/// resolver for the records and a DNSSEC-validating one for their proofs.
pub struct HickoryMailDns {
    plain: TokioResolver,
    validating: TokioResolver,
    validation_timeout: Duration,
    root: OnceCell<DnssecValidation>,
}

impl HickoryMailDns {
    pub fn new(plain: TokioResolver, validating: TokioResolver) -> Self {
        Self {
            plain,
            validating,
            validation_timeout: VALIDATION_TIMEOUT,
            root: OnceCell::new(),
        }
    }

    /// Build from the `--resolvers` servers, or the system resolver.
    pub fn from_resolvers(resolvers: &[String]) -> crate::Result<Self> {
        let (plain, validating) = crate::pqc::dnssec_resolver::resolver_pair(resolvers)?;
        Ok(Self::new(plain, validating))
    }

    async fn records(&self, name: &str, record_type: RecordType) -> Result<Vec<Record>, String> {
        let name = fqdn(name)?;
        match self.plain.lookup(name, record_type).await {
            Ok(lookup) => Ok(lookup
                .answers()
                .iter()
                .filter(|record| record.record_type() == record_type)
                .cloned()
                .collect()),
            Err(error) if error.is_no_records_found() => Ok(Vec::new()),
            Err(error) => Err(error.as_metrics_label().to_string()),
        }
    }

    /// Addresses of one family; a failure is logged here because the caller
    /// may still succeed with the other family.
    async fn family_addresses(
        &self,
        name: &str,
        record_type: RecordType,
    ) -> Result<Vec<IpAddr>, String> {
        let result = self.records(name, record_type).await;
        if let Err(error_code) = &result {
            #[rustfmt::skip]
            tracing::warn!(event_name = ADDRESS_LOOKUP_FAILED, record_type = %record_type, error_code = error_code.as_str(), "Mail DNS address lookup failed for one family");
        }
        Ok(result?.iter().filter_map(|r| address(&r.data)).collect())
    }

    async fn validate(&self, name: Name, record_type: RecordType) -> DnssecValidation {
        let lookup = self.validating.lookup(name, record_type);
        match tokio::time::timeout(self.validation_timeout, lookup).await {
            Ok(result) => validation_from_result(&result, record_type),
            Err(_) => DnssecValidation::Indeterminate,
        }
    }

    /// Validate `name`/`record_type`, keeping a failed verdict only when
    /// the resolver validates the (always signed) root zone.
    async fn validate_against_root(&self, name: &str, record_type: RecordType) -> DnssecValidation {
        let Ok(name) = fqdn(name) else {
            return DnssecValidation::Indeterminate;
        };
        let verdict = self.validate(name, record_type).await;
        let root = *self
            .root
            .get_or_init(|| self.validate(Name::root(), RecordType::SOA))
            .await;
        reconcile_with_root(verdict, root)
    }
}

#[async_trait]
impl MailDnsSource for HickoryMailDns {
    async fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        let records = self.records(name, RecordType::TXT).await?;
        Ok(records.iter().filter_map(|r| txt_string(&r.data)).collect())
    }

    /// Succeeds when either family answers: an IPv4-only host behind a
    /// resolver that fails AAAA queries (or the reverse) still resolves.
    async fn addresses(&self, name: &str) -> Result<Vec<IpAddr>, String> {
        let ipv4 = self.family_addresses(name, RecordType::A).await;
        let ipv6 = self.family_addresses(name, RecordType::AAAA).await;
        match (ipv4, ipv6) {
            (Err(code), Err(_)) => Err(code),
            (ipv4, ipv6) => Ok([ipv4, ipv6].into_iter().flatten().flatten().collect()),
        }
    }

    async fn address_dnssec(&self, name: &str) -> DnssecValidation {
        let record_type = match self.records(name, RecordType::A).await {
            Ok(records) if records.is_empty() => RecordType::AAAA,
            _ => RecordType::A,
        };
        self.validate_against_root(name, record_type).await
    }

    async fn mx_dnssec(&self, domain: &str) -> DnssecValidation {
        self.validate_against_root(domain, RecordType::MX).await
    }

    async fn tlsa(&self, name: &str) -> Result<TlsaAnswer, String> {
        let records: Vec<TlsaRecord> = self
            .records(name, RecordType::TLSA)
            .await?
            .iter()
            .filter_map(|r| tlsa_record(&r.data))
            .collect();
        let dnssec = if records.is_empty() {
            DnssecValidation::Indeterminate
        } else {
            self.validate_against_root(name, RecordType::TLSA).await
        };
        Ok(TlsaAnswer { records, dnssec })
    }
}

fn txt_string(data: &RData) -> Option<String> {
    let RData::TXT(txt) = data else {
        return None;
    };
    let bytes: Vec<u8> = txt
        .txt_data
        .iter()
        .flat_map(|part| part.iter().copied())
        .collect();
    // Whoever controls the zone picks these bytes; the record is reported in
    // every output format, so control characters become hex pairs here once.
    Some(escape_control_chars(&String::from_utf8_lossy(&bytes)))
}

fn address(data: &RData) -> Option<IpAddr> {
    match data {
        RData::A(a) => Some(IpAddr::V4(a.0)),
        RData::AAAA(aaaa) => Some(IpAddr::V6(aaaa.0)),
        _ => None,
    }
}

fn tlsa_record(data: &RData) -> Option<TlsaRecord> {
    let RData::TLSA(tlsa) = data else {
        return None;
    };
    Some(TlsaRecord {
        usage: u8::from(tlsa.cert_usage),
        selector: u8::from(tlsa.selector),
        matching_type: u8::from(tlsa.matching),
        data: tlsa.cert_data.clone(),
    })
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail_security::mta_sts::tests::LogWriter;
    use crate::mail_security::test_dns::{FakeZone, spawn_fake_dns};
    use hickory_resolver::proto::rr::rdata::{A, TXT};

    fn zone() -> FakeZone {
        let mut zone = FakeZone::default();
        zone.txt("_mta-sts.example.test", &["v=STSv1; ", "id=abc"]);
        zone.a("mx.example.test", "192.0.2.10");
        zone.aaaa("mx.example.test", "2001:db8::10");
        zone.aaaa("v6only.example.test", "2001:db8::11");
        zone.tlsa("_25._tcp.mx.example.test", 3, 1, 1, vec![0xab; 32]);
        zone.servfail("broken.example.test");
        zone.a("v4.example.test", "192.0.2.20");
        zone.servfail_type("v4.example.test", RecordType::AAAA);
        zone.aaaa("v6.example.test", "2001:db8::20");
        zone.servfail_type("v6.example.test", RecordType::A);
        zone
    }

    #[tokio::test]
    async fn addresses_survive_a_failed_lookup_of_one_family() {
        let (resolver, server) = spawn_fake_dns(zone()).await;
        let dns = HickoryMailDns::new(resolver.clone(), resolver);
        let logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer_logs = std::sync::Arc::clone(&logs);
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || LogWriter(std::sync::Arc::clone(&writer_logs)))
            .finish();
        let guard = crate::test_tracing::set_subscriber(subscriber);
        let ipv4_only = dns.addresses("v4.example.test").await;
        let ipv6_only = dns.addresses("v6.example.test").await;
        drop(guard);
        server.abort();
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();

        assert_eq!(ipv4_only, Ok(vec!["192.0.2.20".parse().unwrap()]));
        assert_eq!(ipv6_only, Ok(vec!["2001:db8::20".parse().unwrap()]));
        assert_eq!(logs.matches(ADDRESS_LOOKUP_FAILED).count(), 2, "{logs}");
        assert!(logs.contains("\"level\":\"WARN\""), "{logs}");
        assert!(logs.contains("\"record_type\":\"AAAA\""), "{logs}");
        assert!(logs.contains("\"record_type\":\"A\""), "{logs}");
    }

    #[tokio::test]
    async fn hickory_source_reads_txt_addresses_and_tlsa() {
        let (resolver, server) = spawn_fake_dns(zone()).await;
        let dns = HickoryMailDns::new(resolver.clone(), resolver);

        let txt = dns.txt("_mta-sts.example.test").await;
        let none = dns.txt("_smtp._tls.example.test").await;
        let addresses = dns.addresses("mx.example.test").await;
        let tlsa = dns.tlsa("_25._tcp.mx.example.test").await.unwrap();
        let no_tlsa = dns.tlsa("_25._tcp.other.example.test").await.unwrap();
        let broken = dns.txt("broken.example.test").await;
        let broken_addresses = dns.addresses("broken.example.test").await;
        let broken_tlsa = dns.tlsa("broken.example.test").await;
        let invalid = dns.txt("bad..name").await;
        let address_dnssec = dns.address_dnssec("mx.example.test").await;
        let v6_dnssec = dns.address_dnssec("v6only.example.test").await;
        let invalid_dnssec = dns.address_dnssec("bad..name").await;
        let broken_dnssec = dns.address_dnssec("broken.example.test").await;
        server.abort();

        assert_eq!(txt, Ok(vec!["v=STSv1; id=abc".to_string()]));
        assert_eq!(none, Ok(Vec::new()));
        assert_eq!(
            addresses,
            Ok(vec![
                "192.0.2.10".parse().unwrap(),
                "2001:db8::10".parse().unwrap()
            ])
        );
        assert_eq!(
            tlsa.records,
            vec![TlsaRecord {
                usage: 3,
                selector: 1,
                matching_type: 1,
                data: vec![0xab; 32]
            }]
        );
        // A plain fake server returns no proofs and no signed root.
        assert_eq!(tlsa.dnssec, DnssecValidation::Indeterminate);
        assert!(no_tlsa.records.is_empty());
        assert!(broken.is_err());
        assert!(broken_addresses.is_err());
        assert!(broken_tlsa.is_err());
        assert_eq!(invalid, Err("invalid_dns_name".to_string()));
        assert_eq!(address_dnssec, DnssecValidation::Indeterminate);
        assert_eq!(v6_dnssec, DnssecValidation::Indeterminate);
        assert_eq!(invalid_dnssec, DnssecValidation::Indeterminate);
        assert_eq!(broken_dnssec, DnssecValidation::Indeterminate);
    }

    #[tokio::test]
    async fn validation_that_outlives_its_budget_is_indeterminate() {
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = silent.local_addr().unwrap().port();
        let resolver = crate::mail_security::test_dns::resolver_for_port(port);
        let mut dns = HickoryMailDns::new(resolver.clone(), resolver);
        dns.validation_timeout = Duration::from_millis(20);
        assert_eq!(
            dns.validate(Name::root(), RecordType::SOA).await,
            DnssecValidation::Indeterminate
        );
        drop(silent);
    }

    #[test]
    fn txt_record_control_characters_are_escaped() {
        let txt = RData::TXT(TXT::new(vec!["v=STSv1; id=1\u{1b}[2J".to_string()]));
        assert_eq!(txt_string(&txt).as_deref(), Some("v=STSv1; id=1\\1B[2J"));
    }

    #[test]
    fn non_matching_rdata_is_skipped() {
        let a = RData::A(A("127.0.0.1".parse().unwrap()));
        let txt = RData::TXT(TXT::new(vec!["x".to_string()]));
        assert!(txt_string(&a).is_none());
        assert!(tlsa_record(&a).is_none());
        assert!(address(&txt).is_none());
    }

    #[test]
    fn sources_build_from_system_or_custom_resolver_configuration() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _guard = runtime.enter();
        assert!(HickoryMailDns::from_resolvers(&[]).is_ok());
        assert!(HickoryMailDns::from_resolvers(&["127.0.0.1:5353".to_string()]).is_ok());
        assert!(HickoryMailDns::from_resolvers(&["not-an-ip".to_string()]).is_err());
    }
}
