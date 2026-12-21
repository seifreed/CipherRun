// DNSSEC record source backed by the project's hickory resolver configuration:
// the system resolver (or its public fallback), or the `--resolvers` servers.

use super::dnssec::{
    DnskeyInfo, DnssecRecordSource, DnssecValidation, DsRecordInfo, digest_name, key_size_bits,
};
use async_trait::async_trait;
use hickory_resolver::TokioResolver;
use hickory_resolver::lookup::Lookup;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::dnssec::rdata::DNSSECRData;
use hickory_resolver::proto::dnssec::{Proof, PublicKey};
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use std::time::Duration;

/// Upper bound for the chain-of-trust validation, which walks from the root.
const VALIDATION_TIMEOUT: Duration = Duration::from_secs(15);

/// Queries DS/DNSKEY/SOA through a plain resolver and validates through a
/// second resolver over the same servers with DNSSEC validation enabled.
pub struct HickoryDnssecSource {
    plain: TokioResolver,
    validating: TokioResolver,
    validation_timeout: Duration,
}

impl HickoryDnssecSource {
    pub fn new(plain: TokioResolver, validating: TokioResolver) -> Self {
        Self {
            plain,
            validating,
            validation_timeout: VALIDATION_TIMEOUT,
        }
    }

    /// Build from the scan's resolver configuration: the `--resolvers`
    /// servers when given, the system resolver otherwise.
    pub fn from_resolvers(resolvers: &[String]) -> crate::Result<Self> {
        let (plain, validating) = resolver_pair(resolvers)?;
        Ok(Self::new(plain, validating))
    }

    async fn lookup(&self, name: &str, record_type: RecordType) -> Result<Vec<RData>, String> {
        let fqdn = fqdn(name)?;
        match self.plain.lookup(fqdn, record_type).await {
            Ok(lookup) => Ok(lookup
                .answers()
                .iter()
                .filter(|record| record.record_type() == record_type)
                .map(|record| record.data.clone())
                .collect()),
            Err(error) if error.is_no_records_found() => Ok(Vec::new()),
            Err(error) => Err(error.as_metrics_label().to_string()),
        }
    }
}

/// A plain and a DNSSEC-validating resolver over the same servers: the
/// `--resolvers` servers when given, the system resolver otherwise.
pub(crate) fn resolver_pair(resolvers: &[String]) -> crate::Result<(TokioResolver, TokioResolver)> {
    if resolvers.is_empty() {
        return Ok((
            crate::utils::network::build_system_resolver()?,
            crate::utils::network::build_system_validating_resolver()?,
        ));
    }
    let custom = crate::utils::custom_resolvers::CustomResolver::new(resolvers.to_vec())?;
    Ok((
        custom.build_resolver()?,
        custom.build_validating_resolver()?,
    ))
}

pub(crate) fn fqdn(name: &str) -> Result<Name, String> {
    Name::from_ascii(format!("{}.", name.trim_end_matches('.')))
        .map_err(|_| "invalid_dns_name".to_string())
}

#[async_trait]
impl DnssecRecordSource for HickoryDnssecSource {
    async fn is_zone_apex(&self, name: &str) -> Result<bool, String> {
        let fqdn = fqdn(name)?;
        match self.plain.lookup(fqdn.clone(), RecordType::SOA).await {
            Ok(lookup) => Ok(lookup
                .answers()
                .iter()
                .any(|record| record.record_type() == RecordType::SOA && record.name == fqdn)),
            Err(error) if error.is_no_records_found() => Ok(false),
            Err(error) => Err(error.as_metrics_label().to_string()),
        }
    }

    async fn ds_records(&self, zone: &str) -> Result<Vec<DsRecordInfo>, String> {
        let records = self.lookup(zone, RecordType::DS).await?;
        Ok(records.iter().filter_map(ds_info).collect())
    }

    async fn dnskeys(&self, zone: &str) -> Result<Vec<DnskeyInfo>, String> {
        let records = self.lookup(zone, RecordType::DNSKEY).await?;
        Ok(records.iter().filter_map(dnskey_info).collect())
    }

    async fn validate(&self, zone: &str) -> DnssecValidation {
        let Ok(fqdn) = fqdn(zone) else {
            return DnssecValidation::Indeterminate;
        };
        let zone_verdict = self.validate_name(fqdn).await;
        // The root zone is always signed: if it does not validate either, the
        // resolver is not passing DNSSEC records and the zone verdict says
        // nothing about the zone.
        let root_verdict = self.validate_name(Name::root()).await;
        reconcile_with_root(zone_verdict, root_verdict)
    }
}

impl HickoryDnssecSource {
    async fn validate_name(&self, name: Name) -> DnssecValidation {
        let lookup = self.validating.lookup(name, RecordType::SOA);
        match tokio::time::timeout(self.validation_timeout, lookup).await {
            Ok(result) => validation_from_result(&result, RecordType::SOA),
            Err(_) => DnssecValidation::Indeterminate,
        }
    }
}

const RESOLVER_WITHOUT_DNSSEC_EVENT: &str = "pqc.dnssec.resolver.unsupported";

/// Keep a failed zone verdict only when the resolver validates the root zone.
pub(crate) fn reconcile_with_root(
    zone: DnssecValidation,
    root: DnssecValidation,
) -> DnssecValidation {
    match (zone, root) {
        (DnssecValidation::Secure | DnssecValidation::Insecure, _) => zone,
        (_, DnssecValidation::Secure) => zone,
        _ => {
            let (zone_verdict, root_verdict) = (zone.label(), root.label());
            #[rustfmt::skip]
            tracing::debug!(event_name = RESOLVER_WITHOUT_DNSSEC_EVENT, zone_verdict, root_verdict, outcome = "indeterminate", "Resolver does not pass DNSSEC records; root zone did not validate");
            DnssecValidation::Indeterminate
        }
    }
}

fn ds_info(data: &RData) -> Option<DsRecordInfo> {
    let RData::DNSSEC(DNSSECRData::DS(ds)) = data else {
        return None;
    };
    let digest_type = u8::from(ds.digest_type());
    Some(DsRecordInfo {
        key_tag: ds.key_tag(),
        algorithm: u8::from(ds.algorithm()),
        digest_type,
        digest_name: digest_name(digest_type),
    })
}

fn dnskey_info(data: &RData) -> Option<DnskeyInfo> {
    let RData::DNSSEC(DNSSECRData::DNSKEY(key)) = data else {
        return None;
    };
    let public_key = key.public_key();
    let algorithm = u8::from(public_key.algorithm());
    let role = if key.secure_entry_point() {
        "ksk"
    } else {
        "zsk"
    };
    Some(DnskeyInfo {
        key_tag: key.calculate_key_tag().ok(),
        flags: key.flags(),
        role: role.to_string(),
        algorithm,
        key_size_bits: key_size_bits(algorithm, public_key.public_bytes()),
    })
}

/// Map a validating lookup of `record_type` (the apex SOA for zones) to a
/// validation verdict.
pub(crate) fn validation_from_result(
    result: &Result<Lookup, NetError>,
    record_type: RecordType,
) -> DnssecValidation {
    match result {
        Ok(lookup) => validation_from_proofs(
            lookup
                .answers()
                .iter()
                .filter(|record| record.record_type() == record_type)
                .map(|record| record.proof),
        ),
        Err(NetError::Dns(DnsError::DnssecBogus)) => DnssecValidation::Bogus,
        Err(_) => DnssecValidation::Indeterminate,
    }
}

fn validation_from_proofs(proofs: impl Iterator<Item = Proof>) -> DnssecValidation {
    // Proof orders Bogus < Insecure < Secure is not guaranteed; rank explicitly.
    let weakest = proofs.min_by_key(|proof| match proof {
        Proof::Bogus => 0,
        Proof::Indeterminate => 1,
        Proof::Insecure => 2,
        Proof::Secure => 3,
    });
    match weakest {
        Some(Proof::Secure) => DnssecValidation::Secure,
        Some(Proof::Insecure) => DnssecValidation::Insecure,
        Some(Proof::Bogus) => DnssecValidation::Bogus,
        Some(Proof::Indeterminate) | None => DnssecValidation::Indeterminate,
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqc::dnssec::{DnssecStatus, assess};
    use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
    use hickory_resolver::net::runtime::TokioRuntimeProvider;
    use hickory_resolver::proto::dnssec::rdata::{DNSKEY, DS};
    use hickory_resolver::proto::dnssec::{Algorithm, DigestType, PublicKeyBuf};
    use hickory_resolver::proto::op::{Message, Query, ResponseCode};
    use hickory_resolver::proto::rr::Record;
    use hickory_resolver::proto::rr::rdata::{A, SOA};
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::net::UdpSocket;

    fn name(value: &str) -> Name {
        Name::from_ascii(value).unwrap()
    }

    fn soa(owner: &str) -> Record {
        Record::from_rdata(
            name(owner),
            300,
            RData::SOA(SOA::new(
                name("ns.signed.test."),
                name("hostmaster.signed.test."),
                1,
                3600,
                600,
                86400,
                300,
            )),
        )
    }

    fn rsa_key() -> Vec<u8> {
        let mut key = vec![3, 1, 0, 1];
        key.extend(vec![0xc1; 256]);
        key
    }

    /// Answers SOA/DS/DNSKEY for `signed.test.` and SERVFAIL for `fail.test.`.
    async fn spawn_zone_server() -> (TokioResolver, tokio::task::JoinHandle<()>) {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let mut buffer = [0; 4096];
            while let Ok((len, peer)) = socket.recv_from(&mut buffer).await {
                let query = Message::from_vec(&buffer[..len]).unwrap();
                let question = query.queries[0].clone();
                let owner = question.name().to_ascii();
                let mut response = Message::response(query.metadata.id, query.metadata.op_code);
                response.add_queries(query.queries.iter().cloned());
                let zone = name("signed.test.");
                match (owner.as_str(), question.query_type()) {
                    ("fail.test.", _) => {
                        response.metadata.response_code = ResponseCode::ServFail;
                    }
                    ("signed.test.", RecordType::SOA) => {
                        response.add_answer(soa("signed.test."));
                    }
                    ("www.signed.test.", RecordType::SOA) => {
                        response.add_authority(soa("signed.test."));
                    }
                    ("signed.test.", RecordType::DS) => {
                        response.add_answer(Record::from_rdata(
                            zone.clone(),
                            300,
                            RData::DNSSEC(DNSSECRData::DS(DS::new(
                                4242,
                                Algorithm::RSASHA256,
                                DigestType::SHA256,
                                vec![0xaa; 32],
                            ))),
                        ));
                        // A stray A record in the answer must be ignored.
                        response.add_answer(Record::from_rdata(
                            zone.clone(),
                            300,
                            RData::A(A(Ipv4Addr::LOCALHOST)),
                        ));
                    }
                    ("signed.test.", RecordType::DNSKEY) => {
                        for (sep, key) in [(true, rsa_key()), (false, rsa_key())] {
                            response.add_answer(Record::from_rdata(
                                zone.clone(),
                                300,
                                RData::DNSSEC(DNSSECRData::DNSKEY(DNSKEY::new(
                                    true,
                                    sep,
                                    false,
                                    PublicKeyBuf::new(key, Algorithm::RSASHA256),
                                ))),
                            ));
                        }
                    }
                    _ => {
                        response.add_authority(soa("signed.test."));
                    }
                }
                let _ = socket.send_to(&response.to_vec().unwrap(), peer).await;
            }
        });
        let mut udp = ConnectionConfig::udp();
        udp.port = port;
        let config = ResolverConfig::from_parts(
            None,
            Vec::new(),
            vec![NameServerConfig::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                false,
                vec![udp],
            )],
        );
        let resolver = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
            .build()
            .unwrap();
        (resolver, server)
    }

    #[tokio::test]
    async fn hickory_source_reads_typed_ds_and_dnskey_records() {
        let (resolver, server) = spawn_zone_server().await;
        let source = HickoryDnssecSource::new(resolver.clone(), resolver);

        let result = assess(&source, "www.signed.test").await;
        server.abort();

        assert_eq!(result.zone.as_deref(), Some("signed.test"));
        assert_eq!(result.status, DnssecStatus::Signed);
        assert_eq!(
            result.ds_records,
            vec![DsRecordInfo {
                key_tag: 4242,
                algorithm: 8,
                digest_type: 2,
                digest_name: "SHA-256".to_string()
            }]
        );
        assert_eq!(result.dnskeys.len(), 2);
        assert_eq!(result.dnskeys[0].role, "ksk");
        assert_eq!(result.dnskeys[0].flags, 257);
        assert_eq!(result.dnskeys[1].role, "zsk");
        assert_eq!(result.dnskeys[0].key_size_bits, Some(2048));
        assert!(result.dnskeys[0].key_tag.is_some());
        assert_eq!(result.validation, DnssecValidation::Indeterminate);
    }

    #[tokio::test]
    async fn hickory_source_maps_server_failures_to_error_codes() {
        let (resolver, server) = spawn_zone_server().await;
        let source = HickoryDnssecSource::new(resolver.clone(), resolver);

        let apex = source.is_zone_apex("fail.test").await;
        let ds = source.ds_records("fail.test").await;
        let absent = source.ds_records("other.test").await;
        let invalid = source.dnskeys("bad..name").await;
        let invalid_apex = source.is_zone_apex("bad..name").await;
        let invalid_validation = source.validate("bad..name").await;
        let validation = source.validate("signed.test").await;
        server.abort();

        assert!(apex.is_err());
        assert!(ds.is_err());
        assert_eq!(absent, Ok(Vec::new()));
        assert_eq!(invalid, Err("invalid_dns_name".to_string()));
        assert_eq!(invalid_apex, Err("invalid_dns_name".to_string()));
        assert_eq!(invalid_validation, DnssecValidation::Indeterminate);
        // A plain resolver answers without proofs.
        assert_eq!(validation, DnssecValidation::Indeterminate);
    }

    #[tokio::test]
    async fn validation_that_outlives_its_budget_is_indeterminate() {
        let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut udp = ConnectionConfig::udp();
        udp.port = silent.local_addr().unwrap().port();
        let config = ResolverConfig::from_parts(
            None,
            Vec::new(),
            vec![NameServerConfig::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                false,
                vec![udp],
            )],
        );
        let resolver = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
            .build()
            .unwrap();
        let mut source = HickoryDnssecSource::new(resolver.clone(), resolver);
        source.validation_timeout = Duration::from_millis(20);

        assert_eq!(
            source.validate("signed.test").await,
            DnssecValidation::Indeterminate
        );
        drop(silent);
    }

    #[test]
    fn zone_failures_count_only_when_the_root_validates() {
        use DnssecValidation::*;
        assert_eq!(reconcile_with_root(Secure, Bogus), Secure);
        assert_eq!(reconcile_with_root(Insecure, Indeterminate), Insecure);
        assert_eq!(reconcile_with_root(Bogus, Secure), Bogus);
        assert_eq!(reconcile_with_root(Bogus, Bogus), Indeterminate);
        assert_eq!(
            reconcile_with_root(Indeterminate, Indeterminate),
            Indeterminate
        );
    }

    #[test]
    fn non_dnssec_rdata_is_skipped() {
        let data = RData::A(A(Ipv4Addr::LOCALHOST));
        assert!(ds_info(&data).is_none());
        assert!(dnskey_info(&data).is_none());
    }

    #[test]
    fn proofs_map_to_the_weakest_validation_verdict() {
        let verdict = |proofs: Vec<Proof>| validation_from_proofs(proofs.into_iter());
        assert_eq!(verdict(vec![Proof::Secure]), DnssecValidation::Secure);
        assert_eq!(
            verdict(vec![Proof::Secure, Proof::Insecure]),
            DnssecValidation::Insecure
        );
        assert_eq!(
            verdict(vec![Proof::Secure, Proof::Bogus, Proof::Insecure]),
            DnssecValidation::Bogus
        );
        assert_eq!(
            verdict(vec![Proof::Indeterminate, Proof::Secure]),
            DnssecValidation::Indeterminate
        );
        assert_eq!(verdict(Vec::new()), DnssecValidation::Indeterminate);
    }

    #[test]
    fn lookup_results_map_to_validation_verdicts() {
        let mut record = soa("signed.test.");
        record.proof = Proof::Secure;
        let lookup = Lookup::new_with_max_ttl(
            Query::query(name("signed.test."), RecordType::SOA),
            vec![record],
        );
        assert_eq!(
            validation_from_result(&Ok(lookup), RecordType::SOA),
            DnssecValidation::Secure
        );
        assert_eq!(
            validation_from_result(&Err(NetError::Dns(DnsError::DnssecBogus)), RecordType::SOA),
            DnssecValidation::Bogus
        );
        assert_eq!(
            validation_from_result(&Err(NetError::Timeout), RecordType::SOA),
            DnssecValidation::Indeterminate
        );
    }

    #[test]
    fn sources_build_from_system_or_custom_resolver_configuration() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _guard = runtime.enter();
        assert!(HickoryDnssecSource::from_resolvers(&[]).is_ok());
        assert!(HickoryDnssecSource::from_resolvers(&["127.0.0.1:5353".to_string()]).is_ok());
        assert!(HickoryDnssecSource::from_resolvers(&["not-an-ip".to_string()]).is_err());
    }
}
