// DANE for SMTP (RFC 7672): TLSA lookup per MX host, DNSSEC status of the
// RRset, and matching against the certificate chain the MX host presented.

use super::dns::{MailDnsSource, TlsaRecord};
use crate::pqc::dnssec::DnssecValidation;
use serde::Serialize;

const DANE_ASSESSED: &str = "mail_security.dane.assessed";

/// DANE verdict for one MX host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DaneStatus {
    /// No TLSA records at `_25._tcp.<mx>`.
    NotPublished,
    /// The TLSA RRset is DNSSEC-secure and a usable record matches the
    /// presented certificate chain.
    Valid,
    /// The TLSA RRset is DNSSEC-secure but no usable record matches.
    Mismatch,
    /// The RRset is secure but holds no record usable for SMTP (only
    /// PKIX-TA/PKIX-EE or unknown selector/matching types).
    NoUsableRecords,
    /// TLSA records exist but are not DNSSEC-signed: DANE does not apply.
    Insecure,
    /// The TLSA RRset failed DNSSEC validation.
    Bogus,
    /// The resolver did not pass DNSSEC data, so the RRset could not be
    /// validated from here.
    Indeterminate,
    /// The RRset is secure but the scan did not retrieve the MX host's
    /// certificate chain, so matching could not be checked.
    CertificateUnavailable,
    /// The TLSA lookup failed.
    DnsError,
}

impl DaneStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::NotPublished => "not published",
            Self::Valid => "valid (TLSA matches certificate)",
            Self::Mismatch => "MISMATCH (no TLSA record matches the certificate)",
            Self::NoUsableRecords => "no usable TLSA records for SMTP",
            Self::Insecure => "TLSA not DNSSEC-signed (DANE does not apply)",
            Self::Bogus => "DNSSEC BOGUS (TLSA failed validation)",
            Self::Indeterminate => "indeterminate (resolver does not pass DNSSEC)",
            Self::CertificateUnavailable => "certificate chain not retrieved",
            Self::DnsError => "TLSA lookup failed",
        }
    }

    fn code(self) -> &'static str {
        match self {
            Self::NotPublished => "not_published",
            Self::Valid => "valid",
            Self::Mismatch => "mismatch",
            Self::NoUsableRecords => "no_usable_records",
            Self::Insecure => "insecure",
            Self::Bogus => "bogus",
            Self::Indeterminate => "indeterminate",
            Self::CertificateUnavailable => "certificate_unavailable",
            Self::DnsError => "dns_error",
        }
    }
}

/// One TLSA record as reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TlsaRecordInfo {
    pub usage: u8,
    pub selector: u8,
    pub matching_type: u8,
    /// e.g. `DANE-EE`, `DANE-TA`, `PKIX-EE`.
    pub usage_name: String,
    /// Certificate association data, lowercase hex.
    pub data: String,
    /// Usage 2/3 with a known selector and matching type (RFC 7672 §3.1).
    pub usable: bool,
    /// Whether it matches the presented chain; `None` when not checked.
    pub matched: Option<bool>,
}

/// DANE assessment of one MX host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DaneMxReport {
    pub hostname: String,
    pub tlsa_name: String,
    pub status: DaneStatus,
    /// DNSSEC status of the TLSA RRset (`None` when there are no records).
    pub tlsa_dnssec: Option<String>,
    /// DNSSEC status of the MX host's address records (RFC 7672 §2.2.2:
    /// TLSA should only be used when they are secure).
    pub address_dnssec: Option<String>,
    pub records: Vec<TlsaRecordInfo>,
    pub error_code: Option<String>,
}

/// TLSA owner name for SMTP on port 25 of `mx_host`.
pub fn tlsa_name(mx_host: &str) -> String {
    format!("_25._tcp.{}", mx_host.trim_end_matches('.'))
}

fn usage_name(usage: u8) -> String {
    match usage {
        0 => "PKIX-TA".to_string(),
        1 => "PKIX-EE".to_string(),
        2 => "DANE-TA".to_string(),
        3 => "DANE-EE".to_string(),
        other => format!("usage-{other}"),
    }
}

/// Usable for SMTP: DANE-TA(2)/DANE-EE(3), Cert(0)/SPKI(1), Full(0)/SHA-256(1)/SHA-512(2).
fn is_usable(record: &TlsaRecord) -> bool {
    matches!(record.usage, 2 | 3) && record.selector <= 1 && record.matching_type <= 2
}

/// The selected part of a DER certificate: the full certificate or its
/// SubjectPublicKeyInfo.
fn selected_bytes(der: &[u8], selector: u8) -> Option<Vec<u8>> {
    if selector == 0 {
        return Some(der.to_vec());
    }
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    Some(cert.public_key().raw.to_vec())
}

fn association(selected: &[u8], matching_type: u8) -> Vec<u8> {
    match matching_type {
        1 => ring::digest::digest(&ring::digest::SHA256, selected)
            .as_ref()
            .to_vec(),
        2 => ring::digest::digest(&ring::digest::SHA512, selected)
            .as_ref()
            .to_vec(),
        _ => selected.to_vec(),
    }
}

fn cert_matches(record: &TlsaRecord, der: &[u8]) -> bool {
    selected_bytes(der, record.selector)
        .is_some_and(|selected| association(&selected, record.matching_type) == record.data)
}

/// Whether a usable record matches `chain` (leaf first, DER): DANE-EE
/// against the leaf, DANE-TA against an issuer certificate the server sent
/// (RFC 7672 §3.1.2 requires the TA in the presented chain).
pub fn record_matches(record: &TlsaRecord, chain: &[Vec<u8>]) -> bool {
    if !is_usable(record) {
        return false;
    }
    let candidates = if record.usage == 3 {
        &chain[..chain.len().min(1)]
    } else {
        &chain[chain.len().min(1)..]
    };
    candidates.iter().any(|der| cert_matches(record, der))
}

/// Assess DANE for `mx_host`, matching against `chain` (leaf first, DER)
/// when the scan retrieved it.
pub async fn assess_mx(
    dns: &dyn MailDnsSource,
    mx_host: &str,
    chain: Option<&[Vec<u8>]>,
) -> DaneMxReport {
    let name = tlsa_name(mx_host);
    let mut report = DaneMxReport {
        hostname: mx_host.to_string(),
        tlsa_name: name.clone(),
        status: DaneStatus::NotPublished,
        tlsa_dnssec: None,
        address_dnssec: None,
        records: Vec::new(),
        error_code: None,
    };
    match dns.tlsa(&name).await {
        Err(code) => {
            report.status = DaneStatus::DnsError;
            report.error_code = Some(code);
        }
        Ok(answer) if answer.records.is_empty() => {}
        Ok(answer) => {
            report.tlsa_dnssec = Some(answer.dnssec.label().to_string());
            report.address_dnssec = Some(dns.address_dnssec(mx_host).await.label().to_string());
            let secure = answer.dnssec == DnssecValidation::Secure;
            let chain = chain.filter(|chain| !chain.is_empty());
            report.records = answer
                .records
                .iter()
                .map(|record| record_info(record, chain.filter(|_| secure)))
                .collect();
            // DNS answer order varies between queries; keep the output stable.
            report
                .records
                .sort_by_key(|r| (r.usage, r.selector, r.matching_type, r.data.clone()));
            report.status = status_for(answer.dnssec, &report.records, chain.is_some());
        }
    }
    let status = report.status.code();
    #[rustfmt::skip]
    tracing::info!(event_name = DANE_ASSESSED, status, records = report.records.len(), "DANE assessed for MX host");
    report
}

fn record_info(record: &TlsaRecord, chain: Option<&[Vec<u8>]>) -> TlsaRecordInfo {
    TlsaRecordInfo {
        usage: record.usage,
        selector: record.selector,
        matching_type: record.matching_type,
        usage_name: usage_name(record.usage),
        data: hex::encode(&record.data),
        usable: is_usable(record),
        matched: chain.map(|chain| record_matches(record, chain)),
    }
}

fn status_for(dnssec: DnssecValidation, records: &[TlsaRecordInfo], has_chain: bool) -> DaneStatus {
    match dnssec {
        DnssecValidation::Insecure => DaneStatus::Insecure,
        DnssecValidation::Bogus => DaneStatus::Bogus,
        DnssecValidation::Indeterminate | DnssecValidation::NotPerformed => {
            DaneStatus::Indeterminate
        }
        DnssecValidation::Secure if !records.iter().any(|r| r.usable) => {
            DaneStatus::NoUsableRecords
        }
        DnssecValidation::Secure if !has_chain => DaneStatus::CertificateUnavailable,
        DnssecValidation::Secure if records.iter().any(|r| r.matched == Some(true)) => {
            DaneStatus::Valid
        }
        DnssecValidation::Secure => DaneStatus::Mismatch,
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail_security::dns::TlsaAnswer;
    use async_trait::async_trait;
    use std::net::IpAddr;

    struct Chain {
        leaf: Vec<u8>,
        ca: Vec<u8>,
    }

    fn chain() -> Chain {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_params(&ca_params, &ca_key);
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["mx.example.test".to_string()])
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();
        Chain {
            leaf: leaf.der().to_vec(),
            ca: ca.der().to_vec(),
        }
    }

    fn spki(der: &[u8]) -> Vec<u8> {
        selected_bytes(der, 1).unwrap()
    }

    fn sha256(data: &[u8]) -> Vec<u8> {
        association(data, 1)
    }

    fn record(usage: u8, selector: u8, matching_type: u8, data: Vec<u8>) -> TlsaRecord {
        TlsaRecord {
            usage,
            selector,
            matching_type,
            data,
        }
    }

    #[test]
    fn tlsa_matching_vectors() {
        let c = chain();
        let full = vec![c.leaf.clone(), c.ca.clone()];
        // DANE-EE 3 1 1: SHA-256 of the leaf SPKI.
        assert!(record_matches(
            &record(3, 1, 1, sha256(&spki(&c.leaf))),
            &full
        ));
        // DANE-EE 3 0 1 / 3 0 2 / 3 1 0.
        assert!(record_matches(&record(3, 0, 1, sha256(&c.leaf)), &full));
        assert!(record_matches(
            &record(3, 0, 2, association(&c.leaf, 2)),
            &full
        ));
        assert!(record_matches(&record(3, 1, 0, spki(&c.leaf)), &full));
        // DANE-EE never matches an issuer certificate.
        assert!(!record_matches(
            &record(3, 1, 1, sha256(&spki(&c.ca))),
            &full
        ));
        // DANE-TA 2 0 1 matches the CA the server sent, never the leaf.
        assert!(record_matches(&record(2, 0, 1, sha256(&c.ca)), &full));
        assert!(!record_matches(&record(2, 0, 1, sha256(&c.leaf)), &full));
        // DANE-TA is not met when the TA is missing from the chain.
        assert!(!record_matches(&record(2, 0, 1, sha256(&c.ca)), &full[..1]));
        // PKIX usages and unknown types are unusable for SMTP.
        assert!(!record_matches(
            &record(1, 1, 1, sha256(&spki(&c.leaf))),
            &full
        ));
        assert!(!record_matches(&record(3, 2, 1, vec![]), &full));
        assert!(!record_matches(&record(3, 1, 3, vec![]), &full));
        // Unparseable certificates never match an SPKI selector.
        assert!(!record_matches(&record(3, 1, 0, vec![1]), &[vec![1]]));
        assert!(!record_matches(&record(3, 0, 1, sha256(&c.leaf)), &[]));
    }

    #[test]
    fn usage_names_and_labels() {
        let names: Vec<String> = [0, 1, 2, 3, 9].into_iter().map(usage_name).collect();
        assert_eq!(
            names,
            ["PKIX-TA", "PKIX-EE", "DANE-TA", "DANE-EE", "usage-9"]
        );
        for status in [
            DaneStatus::NotPublished,
            DaneStatus::Valid,
            DaneStatus::Mismatch,
            DaneStatus::NoUsableRecords,
            DaneStatus::Insecure,
            DaneStatus::Bogus,
            DaneStatus::Indeterminate,
            DaneStatus::CertificateUnavailable,
            DaneStatus::DnsError,
        ] {
            assert!(!status.label().is_empty());
            let json = serde_json::to_value(status).unwrap();
            assert_eq!(json, status.code());
        }
        assert_eq!(tlsa_name("mx.example.test."), "_25._tcp.mx.example.test");
    }

    struct FakeTlsa(Result<TlsaAnswer, String>);

    #[async_trait]
    impl MailDnsSource for FakeTlsa {
        async fn txt(&self, _name: &str) -> Result<Vec<String>, String> {
            Ok(Vec::new())
        }
        async fn addresses(&self, _name: &str) -> Result<Vec<IpAddr>, String> {
            Ok(Vec::new())
        }
        async fn address_dnssec(&self, _name: &str) -> DnssecValidation {
            DnssecValidation::Secure
        }
        async fn tlsa(&self, _name: &str) -> Result<TlsaAnswer, String> {
            self.0.clone()
        }
    }

    async fn assess_with(
        records: Vec<TlsaRecord>,
        dnssec: DnssecValidation,
        chain: Option<&[Vec<u8>]>,
    ) -> DaneMxReport {
        let dns = FakeTlsa(Ok(TlsaAnswer { records, dnssec }));
        assess_mx(&dns, "mx.example.test", chain).await
    }

    #[tokio::test]
    async fn assessment_covers_every_verdict() {
        let c = chain();
        let full = vec![c.leaf.clone(), c.ca.clone()];
        let good = record(3, 1, 1, sha256(&spki(&c.leaf)));
        let bad = record(3, 1, 1, vec![0; 32]);
        let pkix = record(1, 1, 1, vec![0; 32]);
        use DnssecValidation::*;

        let valid = assess_with(vec![bad.clone(), good.clone()], Secure, Some(&full)).await;
        assert_eq!(valid.status, DaneStatus::Valid);
        let matched = |data: &[u8]| {
            let hex = hex::encode(data);
            valid
                .records
                .iter()
                .find(|r| r.data == hex)
                .unwrap()
                .matched
        };
        assert_eq!(matched(&bad.data), Some(false));
        assert_eq!(matched(&good.data), Some(true));
        // Records are sorted: the all-zero association data comes first.
        assert_eq!(valid.records[0].data, hex::encode(&bad.data));
        assert_eq!(valid.tlsa_dnssec.as_deref(), Some(Secure.label()));
        assert_eq!(valid.address_dnssec.as_deref(), Some(Secure.label()));
        assert_eq!(valid.records[1].usage_name, "DANE-EE");

        let mismatch = assess_with(vec![bad.clone()], Secure, Some(&full)).await;
        assert_eq!(mismatch.status, DaneStatus::Mismatch);
        let unusable = assess_with(vec![pkix], Secure, Some(&full)).await;
        assert_eq!(unusable.status, DaneStatus::NoUsableRecords);
        let no_chain = assess_with(vec![good.clone()], Secure, None).await;
        assert_eq!(no_chain.status, DaneStatus::CertificateUnavailable);
        assert_eq!(no_chain.records[0].matched, None);
        let empty_chain = assess_with(vec![good.clone()], Secure, Some(&[])).await;
        assert_eq!(empty_chain.status, DaneStatus::CertificateUnavailable);
        // Unsigned TLSA is never matched: DANE does not apply.
        let insecure = assess_with(vec![good.clone()], Insecure, Some(&full)).await;
        assert_eq!(insecure.status, DaneStatus::Insecure);
        assert_eq!(insecure.records[0].matched, None);
        let bogus = assess_with(vec![good.clone()], Bogus, Some(&full)).await;
        assert_eq!(bogus.status, DaneStatus::Bogus);
        let unknown = assess_with(vec![good], Indeterminate, Some(&full)).await;
        assert_eq!(unknown.status, DaneStatus::Indeterminate);
        let none = assess_with(Vec::new(), Indeterminate, Some(&full)).await;
        assert_eq!(none.status, DaneStatus::NotPublished);
        assert!(none.tlsa_dnssec.is_none());

        let failed = assess_mx(&FakeTlsa(Err("servfail".into())), "mx.example.test", None).await;
        assert_eq!(failed.status, DaneStatus::DnsError);
        assert_eq!(failed.error_code.as_deref(), Some("servfail"));
        assert_eq!(failed.tlsa_name, "_25._tcp.mx.example.test");
    }
}
