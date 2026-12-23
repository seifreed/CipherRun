// DANE for SMTP (RFC 7672): TLSA lookup per MX host, DNSSEC status of the
// RRset, and matching against the certificate chain the MX host presented.

use super::dns::{MailDnsSource, TlsaRecord};
use crate::pqc::dnssec::DnssecValidation;
use serde::{Deserialize, Serialize};

const DANE_ASSESSED: &str = "mail_security.dane.assessed";

/// DANE verdict for one MX host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaneStatus {
    /// No TLSA records at `_<port>._tcp.<mx>`.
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
    /// The domain's MX RRset is not DNSSEC-signed: DANE does not apply to
    /// its MX hosts (RFC 7672 §2.2.1).
    MxInsecure,
    /// The domain's MX RRset failed DNSSEC validation (RFC 7672 §2.2.1:
    /// delivery must be deferred).
    MxBogus,
    /// The MX RRset's DNSSEC status could not be determined from here.
    MxIndeterminate,
    /// No record matched, but a DANE-TA record names a trust anchor the
    /// server did not send and only carries its digest, so the chain
    /// cannot be checked against it (RFC 7671 §5.2.2).
    AnchorNotPresented,
    /// The MX host's address records are not DNSSEC-signed: DANE does not
    /// apply and the TLSA records are informational (RFC 7672 §2.2.2).
    AddressInsecure,
    /// The MX host's address records failed DNSSEC validation.
    AddressBogus,
    /// The DNSSEC status of the MX host's address records could not be
    /// determined from here, so whether DANE applies is unknown.
    AddressIndeterminate,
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
            Self::MxInsecure => "MX records not DNSSEC-signed (DANE does not apply)",
            Self::MxBogus => "DNSSEC BOGUS (MX records failed validation)",
            Self::MxIndeterminate => "indeterminate (MX DNSSEC status unknown)",
            Self::AnchorNotPresented => {
                "unverified (DANE-TA anchor not sent by the server, TLSA holds only its digest)"
            }
            Self::AddressInsecure => {
                "DANE not applicable: MX address records are not DNSSEC-signed"
            }
            Self::AddressBogus => "DNSSEC BOGUS (MX address records failed validation)",
            Self::AddressIndeterminate => "indeterminate (MX address DNSSEC status unknown)",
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
            Self::MxInsecure => "mx_insecure",
            Self::MxBogus => "mx_bogus",
            Self::MxIndeterminate => "mx_indeterminate",
            Self::AnchorNotPresented => "anchor_not_presented",
            Self::AddressInsecure => "address_insecure",
            Self::AddressBogus => "address_bogus",
            Self::AddressIndeterminate => "address_indeterminate",
        }
    }
}

/// One TLSA record as reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Why a usable record did not match: `no_match`, `chain_not_verified`
    /// (DANE-TA chain does not verify up to the anchor), `name_mismatch`
    /// (DANE-TA leaf does not name the MX host) or `anchor_not_presented`
    /// (DANE-TA anchor absent from the chain and the record holds only a
    /// digest, so it cannot be checked).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
}

/// DANE assessment of one MX host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// TLSA owner name for TCP `port` of `mx_host` (RFC 6698 §3): `_25._tcp`
/// for SMTP relay (RFC 7672), the scanned port otherwise, so the records are
/// matched against the certificate of the service they were published for.
pub fn tlsa_name(mx_host: &str, port: u16) -> String {
    format!("_{port}._tcp.{}", mx_host.trim_end_matches('.'))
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

/// Usable for SMTP: DANE-TA(2)/DANE-EE(3), Cert(0)/SPKI(1), Full(0)/SHA-256(1)/SHA-512(2),
/// with association data of the length the matching type implies (32 bytes
/// for SHA-256, 64 for SHA-512, non-empty for Full). Anything else is
/// "unusable" and ignored (RFC 6698 §2.1, RFC 7671 §4, RFC 7672 §3.1).
fn is_usable(record: &TlsaRecord) -> bool {
    let length_ok = match record.matching_type {
        0 => !record.data.is_empty(),
        1 => record.data.len() == 32,
        2 => record.data.len() == 64,
        _ => false,
    };
    matches!(record.usage, 2 | 3) && record.selector <= 1 && length_ok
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

/// Why a usable TLSA record did not match the presented chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchFailure {
    /// No certificate in the chain hashes to the association data.
    NoMatch,
    /// DANE-TA: the anchor is in the chain but the certificates below it do
    /// not chain to it (signature, CA flag or keyUsage).
    ChainNotVerified,
    /// DANE-TA: the leaf does not name the MX host (RFC 7672 §3.2.2).
    NameMismatch,
    /// DANE-TA: the server omitted the anchor and the record carries only
    /// its digest (`2 x 1`/`2 x 2`), so the chain cannot be verified.
    AnchorNotPresented,
}

impl MatchFailure {
    fn code(self) -> &'static str {
        match self {
            Self::NoMatch => "no_match",
            Self::ChainNotVerified => "chain_not_verified",
            Self::NameMismatch => "name_mismatch",
            Self::AnchorNotPresented => "anchor_not_presented",
        }
    }
}

/// `child` is signed by `issuer`, and `issuer` may sign certificates
/// (basic constraints CA:TRUE, keyUsage keyCertSign when present).
fn issued_by(child: &[u8], issuer: &[u8]) -> bool {
    use crate::certificates::parser::CertificateParser;
    let Ok(info) = CertificateParser::parse_certificate(issuer) else {
        return false;
    };
    info.is_ca
        && !info.key_usage_forbids_cert_signing()
        && crate::certificates::signature_verify::verify_cert_signature(child, issuer)
            .unwrap_or(false)
}

/// `child` is signed by the key in `spki` (DER SubjectPublicKeyInfo).
fn signed_by_spki(child: &[u8], spki: &[u8]) -> bool {
    let (Ok(cert), Ok(key)) = (
        openssl::x509::X509::from_der(child),
        openssl::pkey::PKey::public_key_from_der(spki),
    ) else {
        return false;
    };
    cert.verify(&key).unwrap_or(false)
}

/// A root the server sent: the certificate names itself as issuer and its
/// own key verifies its signature.
fn is_self_signed(der: &[u8]) -> bool {
    x509_parser::parse_x509_certificate(der)
        .is_ok_and(|(_, cert)| cert.subject().as_raw() == cert.issuer().as_raw())
        && crate::certificates::signature_verify::verify_cert_signature(der, der).unwrap_or(false)
}

/// DANE-TA with the anchor absent from `chain` (RFC 7671 §5.2.2): a record
/// that carries the full anchor (`2 0 0` certificate, `2 1 0` public key)
/// must have signed the topmost certificate sent; a digest cannot be
/// checked. A chain that ends in a self-signed root is complete, so the
/// record simply does not match it.
fn check_absent_anchor(record: &TlsaRecord, chain: &[Vec<u8>]) -> Result<(), MatchFailure> {
    let top = chain.last().ok_or(MatchFailure::NoMatch)?;
    let signed = match (record.selector, record.matching_type) {
        (0, 0) => issued_by(top, &record.data),
        (1, 0) => signed_by_spki(top, &record.data),
        _ if chain.len() > 1 && is_self_signed(top) => return Err(MatchFailure::NoMatch),
        _ => return Err(MatchFailure::AnchorNotPresented),
    };
    if signed {
        Ok(())
    } else {
        Err(MatchFailure::NoMatch)
    }
}

/// The leaf names one of `names` (SAN dNSName, CN only without SANs;
/// one-label left-most wildcards per RFC 6125). RFC 7672 §3.2.2: the
/// reference identifiers are the TLSA base domain (the MX host) and the
/// next-hop domain the MX lookup was made for.
fn leaf_names_host(leaf: &[u8], names: &[&str]) -> bool {
    use crate::certificates::parser::CertificateParser;
    use crate::certificates::validator::CertificateValidator;
    let Ok(info) = CertificateParser::parse_certificate(leaf) else {
        return false;
    };
    names.iter().any(|name| {
        CertificateValidator::new(name.to_string()).matches_dane_reference_identifier(&info)
    })
}

/// Check a usable record against `chain` (leaf first, DER) for the
/// reference identifiers `names` (the MX host, then the next-hop domain).
/// DANE-EE matches the leaf only and ignores names and dates (RFC 7672
/// §3.1.1). DANE-TA matches an issuer certificate the server sent
/// (§3.1.2), or an anchor the server omitted whose full certificate or
/// public key the record carries (RFC 7671 §5.2.2); the chain from the leaf
/// up to the anchor must verify (RFC 7671 §5.2) and the leaf must name the
/// MX host or the next-hop domain (§3.2.2).
pub fn check_record(
    record: &TlsaRecord,
    chain: &[Vec<u8>],
    names: &[&str],
) -> Result<(), MatchFailure> {
    if record.usage == 3 {
        return match chain.first() {
            Some(leaf) if cert_matches(record, leaf) => Ok(()),
            _ => Err(MatchFailure::NoMatch),
        };
    }
    let anchor = match (1..chain.len()).find(|&i| cert_matches(record, &chain[i])) {
        Some(anchor) => anchor,
        None => {
            check_absent_anchor(record, chain)?;
            chain.len() - 1
        }
    };
    if !chain[..=anchor]
        .windows(2)
        .all(|pair| issued_by(&pair[0], &pair[1]))
    {
        return Err(MatchFailure::ChainNotVerified);
    }
    if !leaf_names_host(&chain[0], names) {
        return Err(MatchFailure::NameMismatch);
    }
    Ok(())
}

/// Whether a usable record matches `chain` for `mx_host` (see
/// [`check_record`]); unusable records never match.
pub fn record_matches(record: &TlsaRecord, chain: &[Vec<u8>], names: &[&str]) -> bool {
    is_usable(record) && check_record(record, chain, names).is_ok()
}

/// Assess DANE for `mx_host` of the next-hop domain `domain` on `port`,
/// matching against `chain` (leaf first, DER) when the scan retrieved it.
pub async fn assess_mx(
    dns: &dyn MailDnsSource,
    domain: &str,
    mx_host: &str,
    port: u16,
    chain: Option<&[Vec<u8>]>,
) -> DaneMxReport {
    let name = tlsa_name(mx_host, port);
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
            let address = dns.address_dnssec(mx_host).await;
            report.address_dnssec = Some(address.label().to_string());
            // RFC 7672 §2.2.2: TLSA is only used when the address records
            // are secure too; otherwise the records are informational.
            let secure =
                answer.dnssec == DnssecValidation::Secure && address == DnssecValidation::Secure;
            let chain = chain.filter(|chain| !chain.is_empty());
            report.records = answer
                .records
                .iter()
                .map(|record| record_info(record, chain.filter(|_| secure), &[mx_host, domain]))
                .collect();
            // DNS answer order varies between queries; keep the output stable.
            report
                .records
                .sort_by_key(|r| (r.usage, r.selector, r.matching_type, r.data.clone()));
            let status = status_for(answer.dnssec, &report.records, chain.is_some());
            report.status = apply_address_dnssec(status, address);
        }
    }
    let status = report.status.code();
    #[rustfmt::skip]
    tracing::info!(event_name = DANE_ASSESSED, status, records = report.records.len(), "DANE assessed for MX host");
    report
}

/// A verdict that assumed DANE applies to the MX host (the TLSA RRset is
/// secure).
fn assumes_dane_applies(status: DaneStatus) -> bool {
    matches!(
        status,
        DaneStatus::Valid
            | DaneStatus::Mismatch
            | DaneStatus::NoUsableRecords
            | DaneStatus::CertificateUnavailable
            | DaneStatus::AnchorNotPresented
    )
}

/// Apply the DNSSEC status of the MX host's address records (RFC 7672
/// §2.2.2): an SMTP client only uses TLSA when they are secure, so a
/// verdict that assumed DANE applied is replaced. A resolver that does not
/// pass DNSSEC yields `Indeterminate`, never `Insecure`.
fn apply_address_dnssec(status: DaneStatus, address: DnssecValidation) -> DaneStatus {
    match address {
        _ if !assumes_dane_applies(status) => status,
        DnssecValidation::Secure => status,
        DnssecValidation::Insecure => DaneStatus::AddressInsecure,
        DnssecValidation::Bogus => DaneStatus::AddressBogus,
        DnssecValidation::Indeterminate | DnssecValidation::NotPerformed => {
            DaneStatus::AddressIndeterminate
        }
    }
}

/// Apply the DNSSEC status of the domain's MX RRset (RFC 7672 §2.2.1):
/// DANE only applies when the MX lookup is secure, so a verdict that
/// assumed it applied is downgraded. The MX lookup comes before the address
/// lookup, so it also overrides address-level verdicts. TLSA-level failures
/// are kept.
pub fn apply_mx_dnssec(report: &mut DaneMxReport, mx: DnssecValidation) {
    let applies = assumes_dane_applies(report.status)
        || matches!(
            report.status,
            DaneStatus::AddressInsecure
                | DaneStatus::AddressBogus
                | DaneStatus::AddressIndeterminate
        );
    report.status = match mx {
        _ if !applies => report.status,
        DnssecValidation::Secure => report.status,
        DnssecValidation::Insecure => DaneStatus::MxInsecure,
        DnssecValidation::Bogus => DaneStatus::MxBogus,
        DnssecValidation::Indeterminate | DnssecValidation::NotPerformed => {
            DaneStatus::MxIndeterminate
        }
    };
}

fn record_info(record: &TlsaRecord, chain: Option<&[Vec<u8>]>, names: &[&str]) -> TlsaRecordInfo {
    let checked = chain
        .filter(|_| is_usable(record))
        .map(|chain| check_record(record, chain, names));
    TlsaRecordInfo {
        usage: record.usage,
        selector: record.selector,
        matching_type: record.matching_type,
        usage_name: usage_name(record.usage),
        data: hex::encode(&record.data),
        usable: is_usable(record),
        matched: chain.map(|_| matches!(checked, Some(Ok(())))),
        failure: checked.and_then(Result::err).map(|f| f.code().to_string()),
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
        DnssecValidation::Secure
            if records
                .iter()
                .any(|r| r.failure.as_deref() == Some(MatchFailure::AnchorNotPresented.code())) =>
        {
            DaneStatus::AnchorNotPresented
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

    const H: &str = "mx.example.test";

    /// Certificate for `names`, self-signed or issued by `issuer`.
    fn issue(
        names: &[&str],
        ca: bool,
        issuer: Option<&(rcgen::CertificateParams, rcgen::KeyPair)>,
    ) -> (Vec<u8>, (rcgen::CertificateParams, rcgen::KeyPair)) {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
        let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let mut params = CertificateParams::new(names).unwrap();
        if ca {
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        }
        let key = KeyPair::generate().unwrap();
        let cert = match issuer {
            Some((ip, ik)) => params
                .signed_by(&key, &Issuer::from_params(ip, ik))
                .unwrap(),
            None => params.self_signed(&key).unwrap(),
        };
        (cert.der().to_vec(), (params, key))
    }

    #[test]
    fn dane_ta_verifies_the_chain_up_to_the_anchor() {
        let (root, root_id) = issue(&[], true, None);
        let (int, int_id) = issue(&[], true, Some(&root_id));
        let (leaf, _) = issue(&[H], false, Some(&int_id));
        let ta_root = record(2, 0, 1, sha256(&root));
        let ta_int = record(2, 1, 1, sha256(&spki(&int)));
        let full = vec![leaf.clone(), int.clone(), root.clone()];
        assert_eq!(check_record(&ta_root, &full, &[H]), Ok(()));
        assert_eq!(check_record(&ta_int, &full, &[H]), Ok(()));
        // Anchor present but the leaf was not issued under it.
        let (_other_ca, other_id) = issue(&[], true, None);
        let (stray_leaf, _) = issue(&[H], false, Some(&other_id));
        let forged = vec![stray_leaf, int.clone(), root.clone()];
        assert_eq!(
            check_record(&ta_root, &forged, &[H]),
            Err(MatchFailure::ChainNotVerified)
        );
        // A non-CA certificate used as the anchor cannot vouch for the leaf.
        let (non_ca, non_ca_id) = issue(&["ee.example.test"], false, None);
        let (leaf2, _) = issue(&[H], false, Some(&non_ca_id));
        let ta_non_ca = record(2, 0, 1, sha256(&non_ca));
        assert_eq!(
            check_record(&ta_non_ca, &[leaf2, non_ca], &[H]),
            Err(MatchFailure::ChainNotVerified)
        );
        // Anchor missing from the chain: a digest cannot be checked.
        assert_eq!(
            check_record(&ta_root, &full[..2], &[H]),
            Err(MatchFailure::AnchorNotPresented)
        );
        // A complete chain ending in a self-issued root simply does not match.
        let ta_other = record(2, 0, 1, sha256(&_other_ca));
        assert_eq!(
            check_record(&ta_other, &full, &[H]),
            Err(MatchFailure::NoMatch)
        );
        assert_eq!(
            check_record(&ta_root, &[vec![1], root.clone()], &[H]),
            Err(MatchFailure::ChainNotVerified)
        );
        assert!(!issued_by(&leaf, &[1]));
    }

    #[test]
    fn dane_ta_full_anchor_absent_from_the_chain_signs_the_top_certificate() {
        let (root, root_id) = issue(&[], true, None);
        let (int, int_id) = issue(&[], true, Some(&root_id));
        let (leaf, _) = issue(&[H], false, Some(&int_id));
        let sent = vec![leaf.clone(), int.clone()];
        // 2 1 0 / 2 0 0 carry the omitted root: it must sign the top cert.
        let spki_root = record(2, 1, 0, spki(&root));
        let cert_root = record(2, 0, 0, root.clone());
        assert_eq!(check_record(&spki_root, &sent, &[H]), Ok(()));
        assert_eq!(check_record(&cert_root, &sent, &[H]), Ok(()));
        // Leaf sent alone, signed directly by the anchor key.
        let (direct_leaf, _) = issue(&[H], false, Some(&root_id));
        assert_eq!(
            check_record(&spki_root, std::slice::from_ref(&direct_leaf), &[H]),
            Ok(())
        );
        // The chain below the omitted anchor must still verify and name the host.
        let (stray_leaf, _) = issue(&[H], false, Some(&root_id));
        assert_eq!(
            check_record(&spki_root, &[stray_leaf, int.clone()], &[H]),
            Err(MatchFailure::ChainNotVerified)
        );
        let (wrong_leaf, _) = issue(&["other.example.test"], false, Some(&int_id));
        assert_eq!(
            check_record(&spki_root, &[wrong_leaf, int.clone()], &[H]),
            Err(MatchFailure::NameMismatch)
        );
        // A key that did not sign the top certificate, or garbage data.
        let (other, _) = issue(&[], true, None);
        assert_eq!(
            check_record(&record(2, 1, 0, spki(&other)), &sent, &[H]),
            Err(MatchFailure::NoMatch)
        );
        assert_eq!(
            check_record(&record(2, 1, 0, vec![1, 2]), &sent, &[H]),
            Err(MatchFailure::NoMatch)
        );
        assert_eq!(
            check_record(&record(2, 0, 0, other), &sent, &[H]),
            Err(MatchFailure::NoMatch)
        );
        // Digests of an omitted anchor cannot be verified.
        for matching_type in [1, 2] {
            let digest = record(
                2,
                1,
                matching_type,
                association(&spki(&root), matching_type),
            );
            assert_eq!(
                check_record(&digest, &sent, &[H]),
                Err(MatchFailure::AnchorNotPresented)
            );
        }
        assert_eq!(
            check_absent_anchor(&spki_root, &[]),
            Err(MatchFailure::NoMatch)
        );
        assert!(!signed_by_spki(&[1], &spki(&root)));
        assert!(!is_self_signed(&[1]));
    }

    #[test]
    fn dane_ta_requires_the_mx_name_but_dane_ee_does_not() {
        let (root, root_id) = issue(&[], true, None);
        let ta = record(2, 0, 1, sha256(&root));
        let chain_for = |names: &[&str]| {
            let (leaf, _) = issue(names, false, Some(&root_id));
            vec![leaf, root.clone()]
        };
        let wrong = chain_for(&["other.example.test"]);
        assert_eq!(
            check_record(&ta, &wrong, &[H]),
            Err(MatchFailure::NameMismatch)
        );
        // One-label wildcard matches, a deeper name does not.
        assert_eq!(
            check_record(&ta, &chain_for(&["*.example.test"]), &[H]),
            Ok(())
        );
        assert_eq!(
            check_record(&ta, &chain_for(&["*.example.test"]), &["a.mx.example.test"]),
            Err(MatchFailure::NameMismatch)
        );
        // Trailing dot and case in the MX name are normalized.
        assert_eq!(
            check_record(&ta, &chain_for(&[H]), &["MX.Example.Test."]),
            Ok(())
        );
        // DANE-EE ignores the name entirely.
        let ee = record(3, 1, 1, sha256(&spki(&wrong[0])));
        assert_eq!(check_record(&ee, &wrong, &[H]), Ok(()));
        assert!(!leaf_names_host(&[1], &[H]));
        // RFC 7672 §3.2.2: the next-hop domain is a second reference
        // identifier, so a leaf naming only the recipient domain matches.
        let domain_only = chain_for(&["example.test"]);
        assert_eq!(
            check_record(&ta, &domain_only, &[H, "example.test"]),
            Ok(())
        );
        assert_eq!(
            check_record(&ta, &domain_only, &[H]),
            Err(MatchFailure::NameMismatch)
        );
        let codes: Vec<&str> = [
            MatchFailure::NoMatch,
            MatchFailure::ChainNotVerified,
            MatchFailure::NameMismatch,
        ]
        .into_iter()
        .map(MatchFailure::code)
        .collect();
        assert_eq!(codes, ["no_match", "chain_not_verified", "name_mismatch"]);
        assert_eq!(
            MatchFailure::AnchorNotPresented.code(),
            "anchor_not_presented"
        );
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
            &full,
            &[H]
        ));
        // DANE-EE 3 0 1 / 3 0 2 / 3 1 0.
        assert!(record_matches(
            &record(3, 0, 1, sha256(&c.leaf)),
            &full,
            &[H]
        ));
        assert!(record_matches(
            &record(3, 0, 2, association(&c.leaf, 2)),
            &full,
            &[H]
        ));
        assert!(record_matches(&record(3, 1, 0, spki(&c.leaf)), &full, &[H]));
        // DANE-EE never matches an issuer certificate.
        assert!(!record_matches(
            &record(3, 1, 1, sha256(&spki(&c.ca))),
            &full,
            &[H]
        ));
        // DANE-TA 2 0 1 matches the CA the server sent, never the leaf.
        assert!(record_matches(&record(2, 0, 1, sha256(&c.ca)), &full, &[H]));
        assert!(!record_matches(
            &record(2, 0, 1, sha256(&c.leaf)),
            &full,
            &[H]
        ));
        // DANE-TA is not met when the TA is missing from the chain.
        assert!(!record_matches(
            &record(2, 0, 1, sha256(&c.ca)),
            &full[..1],
            &[H]
        ));
        // PKIX usages and unknown types are unusable for SMTP.
        assert!(!record_matches(
            &record(1, 1, 1, sha256(&spki(&c.leaf))),
            &full,
            &[H]
        ));
        assert!(!record_matches(&record(3, 2, 1, vec![]), &full, &[H]));
        assert!(!record_matches(&record(3, 1, 3, vec![]), &full, &[H]));
        // A truncated SHA-256 digest or a SHA-512 one of SHA-256 length is
        // unusable even when it is a prefix of the right value.
        let digest = sha256(&spki(&c.leaf));
        assert!(!record_matches(
            &record(3, 1, 1, digest[..31].to_vec()),
            &full,
            &[H]
        ));
        assert!(!record_matches(&record(3, 1, 2, digest), &full, &[H]));
        assert!(!is_usable(&record(3, 1, 0, Vec::new())));
        assert!(is_usable(&record(3, 1, 2, vec![0; 64])));
        // Unparseable certificates never match an SPKI selector.
        assert!(!record_matches(&record(3, 1, 0, vec![1]), &[vec![1]], &[H]));
        assert!(!record_matches(
            &record(3, 0, 1, sha256(&c.leaf)),
            &[],
            &[H]
        ));
    }

    #[tokio::test]
    async fn mx_dnssec_gates_dane() {
        let c = chain();
        let full = vec![c.leaf.clone(), c.ca.clone()];
        let good = record(3, 1, 1, sha256(&spki(&c.leaf)));
        use DnssecValidation::*;
        let base = assess_with(vec![good.clone()], Secure, Some(&full)).await;
        assert_eq!(base.status, DaneStatus::Valid);
        let gated = |mx: DnssecValidation, from: &DaneMxReport| {
            let mut report = from.clone();
            apply_mx_dnssec(&mut report, mx);
            report.status
        };
        assert_eq!(gated(Secure, &base), DaneStatus::Valid);
        assert_eq!(gated(Insecure, &base), DaneStatus::MxInsecure);
        assert_eq!(gated(Bogus, &base), DaneStatus::MxBogus);
        assert_eq!(gated(Indeterminate, &base), DaneStatus::MxIndeterminate);
        assert_eq!(gated(NotPerformed, &base), DaneStatus::MxIndeterminate);
        // TLSA-level verdicts and absent records are kept.
        let tlsa_bogus = assess_with(vec![good], Bogus, Some(&full)).await;
        assert_eq!(gated(Insecure, &tlsa_bogus), DaneStatus::Bogus);
        let none = assess_with(vec![], Secure, None).await;
        assert_eq!(gated(Insecure, &none), DaneStatus::NotPublished);
        assert_eq!(
            FakeTlsa(Err(String::new()), Secure).mx_dnssec("d").await,
            Secure
        );
    }

    #[tokio::test]
    async fn address_dnssec_gates_dane() {
        let c = chain();
        let full = vec![c.leaf.clone(), c.ca.clone()];
        let good = record(3, 1, 1, sha256(&spki(&c.leaf)));
        let bad = record(3, 1, 1, vec![0; 32]);
        use DnssecValidation::*;
        // RFC 7672 §2.2.2: unsigned address records mean DANE does not
        // apply, so a non-matching TLSA set is not a mismatch and the
        // records are listed unchecked.
        let insecure = assess_with_address(vec![bad.clone()], Secure, Insecure, Some(&full)).await;
        assert_eq!(insecure.status, DaneStatus::AddressInsecure);
        assert_eq!(insecure.status.code(), "address_insecure");
        assert_eq!(insecure.address_dnssec.as_deref(), Some(Insecure.label()));
        assert_eq!(insecure.records[0].matched, None);
        assert_eq!(insecure.records[0].failure, None);
        let not_valid =
            assess_with_address(vec![good.clone()], Secure, Insecure, Some(&full)).await;
        assert_eq!(not_valid.status, DaneStatus::AddressInsecure);
        let bogus = assess_with_address(vec![bad.clone()], Secure, Bogus, Some(&full)).await;
        assert_eq!(bogus.status, DaneStatus::AddressBogus);
        // No evidence either way is indeterminate, never insecure.
        for unknown in [Indeterminate, NotPerformed] {
            let report = assess_with_address(vec![bad.clone()], Secure, unknown, Some(&full)).await;
            assert_eq!(report.status, DaneStatus::AddressIndeterminate);
        }
        // TLSA-level verdicts are kept.
        let tlsa_insecure = assess_with_address(vec![bad.clone()], Insecure, Insecure, None).await;
        assert_eq!(tlsa_insecure.status, DaneStatus::Insecure);
        let tlsa_unknown = assess_with_address(vec![bad], Indeterminate, Indeterminate, None).await;
        assert_eq!(tlsa_unknown.status, DaneStatus::Indeterminate);
        // Secure addresses leave the verdict alone.
        let valid = assess_with_address(vec![good], Secure, Secure, Some(&full)).await;
        assert_eq!(valid.status, DaneStatus::Valid);
        // The MX gate comes first and overrides the address gate.
        for (address, report) in [(Insecure, &insecure), (Bogus, &bogus)] {
            let mut gated = report.clone();
            apply_mx_dnssec(&mut gated, Insecure);
            assert_eq!(gated.status, DaneStatus::MxInsecure, "{address:?}");
            let mut kept = report.clone();
            apply_mx_dnssec(&mut kept, Secure);
            assert_eq!(kept.status, report.status);
        }
        let mut unknown = insecure.clone();
        unknown.status = DaneStatus::AddressIndeterminate;
        apply_mx_dnssec(&mut unknown, Bogus);
        assert_eq!(unknown.status, DaneStatus::MxBogus);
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
            DaneStatus::MxInsecure,
            DaneStatus::MxBogus,
            DaneStatus::MxIndeterminate,
            DaneStatus::AnchorNotPresented,
            DaneStatus::AddressInsecure,
            DaneStatus::AddressBogus,
            DaneStatus::AddressIndeterminate,
        ] {
            assert!(!status.label().is_empty());
            let json = serde_json::to_value(status).unwrap();
            assert_eq!(json, status.code());
        }
        assert_eq!(
            tlsa_name("mx.example.test.", 25),
            "_25._tcp.mx.example.test"
        );
        assert_eq!(
            tlsa_name("mx.example.test", 465),
            "_465._tcp.mx.example.test"
        );
    }

    struct FakeTlsa(Result<TlsaAnswer, String>, DnssecValidation);

    #[async_trait]
    impl MailDnsSource for FakeTlsa {
        async fn txt(&self, _name: &str) -> Result<Vec<String>, String> {
            Ok(Vec::new())
        }
        async fn addresses(&self, _name: &str) -> Result<Vec<IpAddr>, String> {
            Ok(Vec::new())
        }
        async fn address_dnssec(&self, _name: &str) -> DnssecValidation {
            self.1
        }
        async fn tlsa(&self, _name: &str) -> Result<TlsaAnswer, String> {
            self.0.clone()
        }
        async fn mx_dnssec(&self, _domain: &str) -> DnssecValidation {
            DnssecValidation::Secure
        }
    }

    async fn assess_with(
        records: Vec<TlsaRecord>,
        dnssec: DnssecValidation,
        chain: Option<&[Vec<u8>]>,
    ) -> DaneMxReport {
        assess_with_address(records, dnssec, DnssecValidation::Secure, chain).await
    }

    async fn assess_with_address(
        records: Vec<TlsaRecord>,
        dnssec: DnssecValidation,
        address: DnssecValidation,
        chain: Option<&[Vec<u8>]>,
    ) -> DaneMxReport {
        let dns = FakeTlsa(Ok(TlsaAnswer { records, dnssec }), address);
        assess_mx(&dns, "example.test", "mx.example.test", 25, chain).await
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
        // The CA the DANE-TA digest names was not sent: unverifiable.
        let ta_digest = record(2, 0, 1, sha256(&c.ca));
        let leaf_only = vec![c.leaf.clone()];
        let absent = assess_with(vec![bad.clone(), ta_digest], Secure, Some(&leaf_only)).await;
        assert_eq!(absent.status, DaneStatus::AnchorNotPresented);
        assert_eq!(absent.status.code(), "anchor_not_presented");
        assert!(absent.status.label().starts_with("unverified"));
        let unusable = assess_with(vec![pkix], Secure, Some(&full)).await;
        assert_eq!(unusable.status, DaneStatus::NoUsableRecords);
        // Digests of the wrong length are unusable, not mismatches: a set of
        // only malformed records means DANE-authenticated TLS is not required.
        let malformed = vec![
            record(3, 1, 1, vec![0; 31]),
            record(3, 1, 2, vec![0; 32]),
            record(3, 1, 0, Vec::new()),
        ];
        let malformed_only = assess_with(malformed.clone(), Secure, Some(&full)).await;
        assert_eq!(malformed_only.status, DaneStatus::NoUsableRecords);
        assert!(malformed_only.records.iter().all(|r| !r.usable));
        // A malformed record next to a matching one is ignored.
        let mut with_good = malformed;
        with_good.push(good.clone());
        let ignored = assess_with(with_good, Secure, Some(&full)).await;
        assert_eq!(ignored.status, DaneStatus::Valid);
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

        let failed = assess_mx(
            &FakeTlsa(Err("servfail".into()), DnssecValidation::Secure),
            "example.test",
            "mx.example.test",
            25,
            None,
        )
        .await;
        assert_eq!(failed.status, DaneStatus::DnsError);
        assert_eq!(failed.error_code.as_deref(), Some("servfail"));
        assert_eq!(failed.tlsa_name, "_25._tcp.mx.example.test");
    }
}
