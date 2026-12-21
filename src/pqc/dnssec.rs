// DNSSEC posture of the scanned zone, assessed from a post-quantum angle.
//
// Every DNSSEC signing algorithm standardised today (RSA, ECDSA, EdDSA, and the
// legacy DSA/GOST/MD5 ones) relies on mathematics a cryptographically relevant
// quantum computer could break, so a signed zone is quantum-vulnerable by
// construction and there is no standardised post-quantum algorithm to migrate to
// yet. An unsigned zone has a more immediate problem: its answers carry no origin
// authentication at all, quantum computer or not.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Instant;

const ASSESSMENT_EVENT: &str = "pqc.dnssec.assessment.completed";
const LOOKUP_FAILED_EVENT: &str = "pqc.dnssec.lookup.failed";

/// Whether, and how consistently, the zone publishes DNSSEC records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnssecStatus {
    /// DS at the parent and DNSKEY at the apex.
    Signed,
    /// No DS and no DNSKEY: the zone is not signed.
    Unsigned,
    /// DNSKEY published but the parent has no DS, so validators treat the zone as unsigned.
    DnskeyWithoutDs,
    /// The parent publishes DS but the zone serves no DNSKEY, so validation fails.
    DsWithoutDnskey,
    /// The DNS lookups failed or the zone apex could not be found.
    Inconclusive,
    /// The target is an IP address, so there is no zone to assess.
    NotApplicable,
}

impl DnssecStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Signed => "signed",
            Self::Unsigned => "unsigned",
            Self::DnskeyWithoutDs => "DNSKEY without DS at the parent",
            Self::DsWithoutDnskey => "DS without DNSKEY at the apex",
            Self::Inconclusive => "inconclusive",
            Self::NotApplicable => "not applicable",
        }
    }
}

/// Result of validating the zone's chain of trust from the root trust anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnssecValidation {
    /// The chain of trust validated.
    Secure,
    /// The resolver proved there is no chain of trust (unsigned delegation or unsupported algorithm).
    Insecure,
    /// The chain should validate but does not.
    Bogus,
    /// The validator could not obtain the records it needed.
    Indeterminate,
    /// Validation was not attempted (unsigned zone, IP target or failed lookups).
    NotPerformed,
}

impl DnssecValidation {
    pub fn label(self) -> &'static str {
        match self {
            Self::Secure => "secure",
            Self::Insecure => "insecure",
            Self::Bogus => "bogus",
            Self::Indeterminate => "indeterminate",
            Self::NotPerformed => "not performed",
        }
    }
}

/// Classical (pre-quantum) standing of a DNSSEC algorithm per RFC 8624.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassicalStrength {
    /// MUST or RECOMMENDED for signing.
    Recommended,
    /// MAY / acceptable for signing.
    Acceptable,
    /// NOT RECOMMENDED or MUST NOT for signing (MD5, SHA-1, DSA, GOST).
    Weak,
    /// Not an algorithm RFC 8624 covers.
    Unknown,
}

/// One DNSSEC signing algorithm seen in the zone's DS or DNSKEY records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnssecAlgorithm {
    pub number: u8,
    pub name: String,
    pub classical_strength: ClassicalStrength,
    /// `None` for algorithm numbers whose construction is unknown.
    pub quantum_vulnerable: Option<bool>,
}

/// A DS record published by the parent zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsRecordInfo {
    pub key_tag: u16,
    pub algorithm: u8,
    pub digest_type: u8,
    pub digest_name: String,
}

/// A DNSKEY record published at the zone apex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnskeyInfo {
    pub key_tag: Option<u16>,
    pub flags: u16,
    /// `ksk` when the Secure Entry Point flag is set, `zsk` otherwise.
    pub role: String,
    pub algorithm: u8,
    /// RSA modulus size or the curve size of ECDSA/EdDSA keys.
    pub key_size_bits: Option<u32>,
}

/// DNSSEC posture of the zone that contains the scanned hostname.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnssecAssessment {
    pub hostname: String,
    /// Zone apex found by walking up from the hostname with SOA queries.
    pub zone: Option<String>,
    pub status: DnssecStatus,
    pub validation: DnssecValidation,
    pub ds_records: Vec<DsRecordInfo>,
    pub dnskeys: Vec<DnskeyInfo>,
    pub algorithms: Vec<DnssecAlgorithm>,
    /// `Some(true)` when the zone is signed with algorithms a quantum computer could forge.
    pub quantum_vulnerable: Option<bool>,
    /// True when a SHA-1 based algorithm or DS digest is in use.
    pub legacy_sha1: bool,
    pub findings: Vec<String>,
    /// Stable error code when the assessment is inconclusive.
    pub error: Option<String>,
}

/// DNS lookups the assessment needs; lets tests use canned records.
#[async_trait]
pub trait DnssecRecordSource: Send + Sync {
    /// True when `name` owns an SOA record, i.e. is a zone apex.
    async fn is_zone_apex(&self, name: &str) -> Result<bool, String>;
    /// DS records for `zone` (answered by the parent zone).
    async fn ds_records(&self, zone: &str) -> Result<Vec<DsRecordInfo>, String>;
    /// DNSKEY records at the apex of `zone`.
    async fn dnskeys(&self, zone: &str) -> Result<Vec<DnskeyInfo>, String>;
    /// Validate the zone's chain of trust.
    async fn validate(&self, zone: &str) -> DnssecValidation;
}

/// Name of a DNSSEC algorithm number (IANA registry, RFC 8624).
pub fn algorithm_name(number: u8) -> String {
    let name = match number {
        1 => "RSAMD5",
        3 => "DSA",
        5 => "RSASHA1",
        6 => "DSA-NSEC3-SHA1",
        7 => "RSASHA1-NSEC3-SHA1",
        8 => "RSASHA256",
        10 => "RSASHA512",
        12 => "ECC-GOST",
        13 => "ECDSAP256SHA256",
        14 => "ECDSAP384SHA384",
        15 => "ED25519",
        16 => "ED448",
        other => return format!("ALG{other}"),
    };
    name.to_string()
}

/// Classify a DNSSEC algorithm number.
pub fn classify_algorithm(number: u8) -> DnssecAlgorithm {
    let classical_strength = match number {
        8 | 13 | 15 => ClassicalStrength::Recommended,
        10 | 14 | 16 => ClassicalStrength::Acceptable,
        1 | 3 | 5 | 6 | 7 | 12 => ClassicalStrength::Weak,
        _ => ClassicalStrength::Unknown,
    };
    let quantum_vulnerable = match classical_strength {
        ClassicalStrength::Unknown => None,
        _ => Some(true),
    };
    DnssecAlgorithm {
        number,
        name: algorithm_name(number),
        classical_strength,
        quantum_vulnerable,
    }
}

/// Name of a DS digest type.
pub fn digest_name(digest_type: u8) -> String {
    let name = match digest_type {
        1 => "SHA-1",
        2 => "SHA-256",
        3 => "GOST R 34.11-94",
        4 => "SHA-384",
        other => return format!("DIGEST{other}"),
    };
    name.to_string()
}

/// Key size of a DNSKEY public key in its wire form.
pub fn key_size_bits(algorithm: u8, public_key: &[u8]) -> Option<u32> {
    match algorithm {
        1 | 5 | 7 | 8 | 10 => rsa_modulus_bits(public_key),
        13 | 15 => Some(256),
        14 => Some(384),
        16 => Some(456),
        _ => None,
    }
}

/// RSA modulus size from an RFC 3110 public key (exponent length, exponent, modulus).
fn rsa_modulus_bits(key: &[u8]) -> Option<u32> {
    let (exponent_len, offset) = match *key.first()? {
        0 => (
            usize::from(u16::from_be_bytes([*key.get(1)?, *key.get(2)?])),
            3,
        ),
        length => (usize::from(length), 1),
    };
    let modulus = key.get(offset + exponent_len..)?;
    let leading_zero_bytes = modulus.iter().take_while(|byte| **byte == 0).count();
    let significant = &modulus[leading_zero_bytes..];
    let first = significant.first()?;
    let bits = (significant.len() - 1) * 8 + (8 - first.leading_zeros() as usize);
    u32::try_from(bits).ok()
}

/// Assess the DNSSEC posture of the zone containing `hostname`.
pub async fn assess(source: &dyn DnssecRecordSource, hostname: &str) -> DnssecAssessment {
    let started = Instant::now();
    let assessment = assess_inner(source, hostname).await;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let (status, validation) = (assessment.status.label(), assessment.validation.label());
    let zone = assessment.zone.as_deref().unwrap_or("");
    #[rustfmt::skip]
    tracing::debug!(event_name = ASSESSMENT_EVENT, zone, status, validation, algorithm_count = assessment.algorithms.len(), duration_ms, "DNSSEC assessment completed");
    assessment
}

async fn assess_inner(source: &dyn DnssecRecordSource, hostname: &str) -> DnssecAssessment {
    let name = hostname.trim_end_matches('.').to_ascii_lowercase();
    let mut assessment = DnssecAssessment::empty(&name);

    if name.parse::<IpAddr>().is_ok() {
        assessment.status = DnssecStatus::NotApplicable;
        assessment.findings.push(
            "Target is an IP address: there is no DNS zone whose DNSSEC can be assessed"
                .to_string(),
        );
        return assessment;
    }

    let zone = match find_zone_apex(source, &name).await {
        Ok(Some(zone)) => zone,
        Ok(None) => return assessment.inconclusive("zone_apex_not_found"),
        Err(code) => return assessment.inconclusive(&code),
    };
    assessment.zone = Some(zone.clone());

    let ds_records = match source.ds_records(&zone).await {
        Ok(records) => records,
        Err(code) => return assessment.lookup_failed("DS", &code),
    };
    let dnskeys = match source.dnskeys(&zone).await {
        Ok(records) => records,
        Err(code) => return assessment.lookup_failed("DNSKEY", &code),
    };

    assessment.status = match (ds_records.is_empty(), dnskeys.is_empty()) {
        (false, false) => DnssecStatus::Signed,
        (true, true) => DnssecStatus::Unsigned,
        (true, false) => DnssecStatus::DnskeyWithoutDs,
        (false, true) => DnssecStatus::DsWithoutDnskey,
    };
    assessment.ds_records = ds_records;
    assessment.dnskeys = dnskeys;

    if assessment.status == DnssecStatus::Unsigned {
        assessment.findings.push(format!(
            "Zone {zone} is not DNSSEC-signed: DNS answers carry no origin authentication, independent of quantum computing"
        ));
        return assessment;
    }

    assessment.validation = source.validate(&zone).await;
    assessment.classify();
    assessment
}

/// Walk up from `name` until a label owns an SOA record. Stops before the TLD.
async fn find_zone_apex(
    source: &dyn DnssecRecordSource,
    name: &str,
) -> Result<Option<String>, String> {
    let mut candidate = name;
    while candidate.contains('.') {
        if source.is_zone_apex(candidate).await? {
            return Ok(Some(candidate.to_string()));
        }
        candidate = candidate.split_once('.').map_or("", |(_, parent)| parent);
    }
    Ok(None)
}

impl DnssecAssessment {
    fn empty(hostname: &str) -> Self {
        Self {
            hostname: hostname.to_string(),
            zone: None,
            status: DnssecStatus::Inconclusive,
            validation: DnssecValidation::NotPerformed,
            ds_records: Vec::new(),
            dnskeys: Vec::new(),
            algorithms: Vec::new(),
            quantum_vulnerable: None,
            legacy_sha1: false,
            findings: Vec::new(),
            error: None,
        }
    }

    /// Assessment for a hostname whose DNS could not be queried at all.
    pub fn unavailable(hostname: &str, error_code: &str) -> Self {
        Self::empty(hostname).inconclusive(error_code)
    }

    fn inconclusive(mut self, error_code: &str) -> Self {
        self.status = DnssecStatus::Inconclusive;
        self.error = Some(error_code.to_string());
        self.findings.push(
            "DNSSEC status could not be determined: the DNS lookups through the configured resolver failed"
                .to_string(),
        );
        self
    }

    fn lookup_failed(self, record_type: &str, error_code: &str) -> Self {
        let zone = self.zone.as_deref().unwrap_or("");
        #[rustfmt::skip]
        tracing::warn!(event_name = LOOKUP_FAILED_EVENT, zone, record_type, error_code, outcome = "inconclusive", "DNSSEC lookup failed");
        self.inconclusive(error_code)
    }

    /// Fill algorithms, quantum and legacy flags, and findings for a zone with DNSSEC records.
    fn classify(&mut self) {
        let numbers: BTreeSet<u8> = self
            .ds_records
            .iter()
            .map(|ds| ds.algorithm)
            .chain(self.dnskeys.iter().map(|key| key.algorithm))
            .collect();
        self.algorithms = numbers.into_iter().map(classify_algorithm).collect();
        let sha1_ds = self.ds_records.iter().any(|ds| ds.digest_type == 1);
        let sha1_algorithm = self
            .algorithms
            .iter()
            // DSA/SHA1 (3), RSASHA1 (5), DSA-NSEC3-SHA1 (6), RSASHA1-NSEC3-SHA1 (7).
            .any(|alg| matches!(alg.number, 3 | 5..=7));
        self.legacy_sha1 = sha1_ds || sha1_algorithm;
        self.quantum_vulnerable = self
            .algorithms
            .iter()
            .any(|alg| alg.quantum_vulnerable == Some(true))
            .then_some(true);

        self.push_status_finding();
        self.push_algorithm_findings(sha1_ds);
        self.push_validation_finding();
    }

    fn push_status_finding(&mut self) {
        let zone = self.zone.clone().unwrap_or_default();
        match self.status {
            DnssecStatus::DnskeyWithoutDs => self.findings.push(format!(
                "Zone {zone} publishes DNSKEY but the parent has no DS record: validating resolvers treat it as unsigned"
            )),
            DnssecStatus::DsWithoutDnskey => self.findings.push(format!(
                "The parent publishes DS for {zone} but the zone serves no DNSKEY: validating resolvers will fail to resolve it"
            )),
            _ => {}
        }
    }

    fn push_algorithm_findings(&mut self, sha1_ds: bool) {
        if self.quantum_vulnerable == Some(true) {
            let names: Vec<&str> = self
                .algorithms
                .iter()
                .filter(|alg| alg.quantum_vulnerable == Some(true))
                .map(|alg| alg.name.as_str())
                .collect();
            self.findings.push(format!(
                "DNSSEC signatures use {} (RSA/ECDSA/EdDSA family), which a cryptographically relevant quantum computer could forge. No post-quantum DNSSEC algorithm is standardised yet; IETF drafts are still exploring post-quantum signatures for DNSSEC, so there is nothing to migrate to today",
                names.join(", ")
            ));
        }
        for alg in &self.algorithms {
            if alg.classical_strength == ClassicalStrength::Weak {
                self.findings.push(format!(
                    "Algorithm {} ({}) is weak today, before any quantum computer: RFC 8624 marks it NOT RECOMMENDED or MUST NOT for signing; migrate to ECDSAP256SHA256 (13) or ED25519 (15)",
                    alg.number, alg.name
                ));
            }
        }
        if sha1_ds {
            self.findings.push(
                "A DS record uses a SHA-1 digest, which RFC 8624 says MUST NOT be used for new delegations; publish a SHA-256 DS instead"
                    .to_string(),
            );
        }
        let short_rsa = self.dnskeys.iter().any(|key| {
            matches!(key.algorithm, 1 | 5 | 7 | 8 | 10)
                && key.key_size_bits.is_some_and(|bits| bits < 2048)
        });
        if short_rsa {
            self.findings.push(
                "An RSA DNSKEY is shorter than 2048 bits, below current classical key-size guidance"
                    .to_string(),
            );
        }
    }

    fn push_validation_finding(&mut self) {
        let finding = match self.validation {
            DnssecValidation::Bogus => {
                "The DNSSEC chain of trust for this zone did not validate (bogus) although the resolver validates the root zone: the zone's DNSSEC is likely misconfigured"
            }
            DnssecValidation::Indeterminate => {
                "The DNSSEC chain of trust could not be checked: the configured resolver did not return the records validation needs (many home and hotspot resolvers strip DNSSEC signatures; try --resolvers 1.1.1.1)"
            }
            _ => return,
        };
        self.findings.push(finding.to_string());
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Default)]
    struct FakeSource {
        apexes: Vec<&'static str>,
        apex_error: Option<&'static str>,
        ds: HashMap<&'static str, Vec<DsRecordInfo>>,
        ds_error: Option<&'static str>,
        dnskeys: HashMap<&'static str, Vec<DnskeyInfo>>,
        dnskey_error: Option<&'static str>,
        validation: Option<DnssecValidation>,
        apex_queries: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl DnssecRecordSource for FakeSource {
        async fn is_zone_apex(&self, name: &str) -> Result<bool, String> {
            self.apex_queries.lock().unwrap().push(name.to_string());
            if let Some(error) = self.apex_error {
                return Err(error.to_string());
            }
            Ok(self.apexes.contains(&name))
        }

        async fn ds_records(&self, zone: &str) -> Result<Vec<DsRecordInfo>, String> {
            if let Some(error) = self.ds_error {
                return Err(error.to_string());
            }
            Ok(self.ds.get(zone).cloned().unwrap_or_default())
        }

        async fn dnskeys(&self, zone: &str) -> Result<Vec<DnskeyInfo>, String> {
            if let Some(error) = self.dnskey_error {
                return Err(error.to_string());
            }
            Ok(self.dnskeys.get(zone).cloned().unwrap_or_default())
        }

        async fn validate(&self, _zone: &str) -> DnssecValidation {
            self.validation
                .expect("validation must not run for this zone")
        }
    }

    fn ds(algorithm: u8, digest_type: u8) -> DsRecordInfo {
        DsRecordInfo {
            key_tag: 2371,
            algorithm,
            digest_type,
            digest_name: digest_name(digest_type),
        }
    }

    fn key(algorithm: u8, flags: u16, bits: Option<u32>) -> DnskeyInfo {
        DnskeyInfo {
            key_tag: Some(2371),
            flags,
            role: if flags & 1 == 1 { "ksk" } else { "zsk" }.to_string(),
            algorithm,
            key_size_bits: bits,
        }
    }

    fn signed_source(
        zone: &'static str,
        ds_records: Vec<DsRecordInfo>,
        keys: Vec<DnskeyInfo>,
        validation: DnssecValidation,
    ) -> FakeSource {
        FakeSource {
            apexes: vec![zone],
            ds: HashMap::from([(zone, ds_records)]),
            dnskeys: HashMap::from([(zone, keys)]),
            validation: Some(validation),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn signed_ecdsa_zone_is_quantum_vulnerable_and_secure() {
        let source = signed_source(
            "cloudflare.com",
            vec![ds(13, 2)],
            vec![key(13, 257, Some(256)), key(13, 256, Some(256))],
            DnssecValidation::Secure,
        );
        let result = assess(&source, "www.Cloudflare.com.").await;

        assert_eq!(result.hostname, "www.cloudflare.com");
        assert_eq!(result.zone.as_deref(), Some("cloudflare.com"));
        assert_eq!(result.status, DnssecStatus::Signed);
        assert_eq!(result.validation, DnssecValidation::Secure);
        assert_eq!(result.algorithms, vec![classify_algorithm(13)]);
        assert_eq!(result.quantum_vulnerable, Some(true));
        assert!(!result.legacy_sha1);
        assert_eq!(result.findings.len(), 1);
        assert!(result.findings[0].contains("ECDSAP256SHA256"));
        assert!(result.findings[0].contains("No post-quantum DNSSEC algorithm is standardised"));
        assert_eq!(
            *source.apex_queries.lock().unwrap(),
            vec!["www.cloudflare.com", "cloudflare.com"]
        );
    }

    #[tokio::test]
    async fn unsigned_zone_reports_missing_authentication_without_validation() {
        let source = FakeSource {
            apexes: vec!["github.com"],
            ..Default::default()
        };
        let result = assess(&source, "github.com").await;

        assert_eq!(result.status, DnssecStatus::Unsigned);
        assert_eq!(result.validation, DnssecValidation::NotPerformed);
        assert_eq!(result.quantum_vulnerable, None);
        assert!(result.algorithms.is_empty());
        assert!(result.findings[0].contains("no origin authentication"));
    }

    #[tokio::test]
    async fn legacy_sha1_rsa_zone_reports_every_classical_weakness() {
        let source = signed_source(
            "legacy.example",
            vec![ds(5, 1), ds(8, 2)],
            vec![key(5, 257, Some(2048)), key(8, 256, Some(1024))],
            DnssecValidation::Bogus,
        );
        let result = assess(&source, "legacy.example").await;

        assert!(result.legacy_sha1);
        assert_eq!(result.algorithms.len(), 2);
        assert_eq!(
            result.algorithms[0].classical_strength,
            ClassicalStrength::Weak
        );
        let findings = result.findings.join("\n");
        assert!(findings.contains("RSASHA1, RSASHA256"));
        assert!(findings.contains("Algorithm 5 (RSASHA1) is weak today"));
        assert!(findings.contains("SHA-1 digest"));
        assert!(findings.contains("shorter than 2048 bits"));
        assert!(findings.contains("(bogus)"));
    }

    #[tokio::test]
    async fn dsa_sha1_zone_is_legacy_sha1() {
        let source = signed_source(
            "dsa.example",
            vec![ds(3, 2)],
            vec![key(3, 257, None)],
            DnssecValidation::Secure,
        );
        let result = assess(&source, "dsa.example").await;

        assert!(result.legacy_sha1);
        assert!(
            result
                .findings
                .join("\n")
                .contains("Algorithm 3 (DSA) is weak today")
        );
    }

    #[tokio::test]
    async fn partial_deployments_are_reported() {
        let only_keys = FakeSource {
            apexes: vec!["island.example"],
            dnskeys: HashMap::from([("island.example", vec![key(15, 257, Some(256))])]),
            validation: Some(DnssecValidation::Insecure),
            ..Default::default()
        };
        let result = assess(&only_keys, "island.example").await;
        assert_eq!(result.status, DnssecStatus::DnskeyWithoutDs);
        assert!(result.findings[0].contains("no DS record"));
        assert_eq!(result.validation, DnssecValidation::Insecure);

        let only_ds = FakeSource {
            apexes: vec!["broken.example"],
            ds: HashMap::from([("broken.example", vec![ds(250, 2)])]),
            validation: Some(DnssecValidation::Indeterminate),
            ..Default::default()
        };
        let result = assess(&only_ds, "broken.example").await;
        assert_eq!(result.status, DnssecStatus::DsWithoutDnskey);
        assert_eq!(result.quantum_vulnerable, None);
        assert_eq!(
            result.algorithms[0].classical_strength,
            ClassicalStrength::Unknown
        );
        let findings = result.findings.join("\n");
        assert!(findings.contains("serves no DNSKEY"));
        assert!(findings.contains("could not be checked"));
    }

    #[tokio::test]
    async fn ip_targets_are_not_applicable() {
        let source = FakeSource::default();
        let result = assess(&source, "192.0.2.10").await;
        assert_eq!(result.status, DnssecStatus::NotApplicable);
        assert!(source.apex_queries.lock().unwrap().is_empty());
        assert_eq!(
            assess(&source, "2001:db8::1").await.status,
            DnssecStatus::NotApplicable
        );
    }

    #[tokio::test]
    async fn lookup_failures_are_inconclusive_with_error_codes() {
        let apex_failure = FakeSource {
            apex_error: Some("dns_timeout"),
            ..Default::default()
        };
        let result = assess(&apex_failure, "example.com").await;
        assert_eq!(result.status, DnssecStatus::Inconclusive);
        assert_eq!(result.error.as_deref(), Some("dns_timeout"));

        let no_apex = FakeSource::default();
        let result = assess(&no_apex, "a.b.example").await;
        assert_eq!(result.error.as_deref(), Some("zone_apex_not_found"));
        assert_eq!(
            *no_apex.apex_queries.lock().unwrap(),
            vec!["a.b.example", "b.example"]
        );

        let ds_failure = FakeSource {
            apexes: vec!["example.com"],
            ds_error: Some("dns_servfail"),
            ..Default::default()
        };
        let result = assess(&ds_failure, "example.com").await;
        assert_eq!(result.status, DnssecStatus::Inconclusive);
        assert_eq!(result.zone.as_deref(), Some("example.com"));
        assert_eq!(result.error.as_deref(), Some("dns_servfail"));

        let key_failure = FakeSource {
            apexes: vec!["example.com"],
            dnskey_error: Some("dns_refused"),
            ..Default::default()
        };
        let result = assess(&key_failure, "example.com").await;
        assert_eq!(result.error.as_deref(), Some("dns_refused"));

        let unavailable = DnssecAssessment::unavailable("example.com", "resolver_config");
        assert_eq!(unavailable.status, DnssecStatus::Inconclusive);
        assert_eq!(unavailable.error.as_deref(), Some("resolver_config"));
    }

    #[test]
    fn algorithm_and_digest_tables_follow_the_iana_registry() {
        let names: Vec<String> = [1, 3, 5, 6, 7, 8, 10, 12, 13, 14, 15, 16, 253]
            .into_iter()
            .map(algorithm_name)
            .collect();
        assert_eq!(
            names,
            [
                "RSAMD5",
                "DSA",
                "RSASHA1",
                "DSA-NSEC3-SHA1",
                "RSASHA1-NSEC3-SHA1",
                "RSASHA256",
                "RSASHA512",
                "ECC-GOST",
                "ECDSAP256SHA256",
                "ECDSAP384SHA384",
                "ED25519",
                "ED448",
                "ALG253"
            ]
        );
        assert_eq!(
            classify_algorithm(14).classical_strength,
            ClassicalStrength::Acceptable
        );
        assert_eq!(classify_algorithm(16).quantum_vulnerable, Some(true));
        assert_eq!(classify_algorithm(253).quantum_vulnerable, None);
        let digests: Vec<String> = [1, 2, 3, 4, 9].into_iter().map(digest_name).collect();
        assert_eq!(
            digests,
            ["SHA-1", "SHA-256", "GOST R 34.11-94", "SHA-384", "DIGEST9"]
        );
    }

    #[test]
    fn key_sizes_come_from_the_public_key_wire_form() {
        let mut rsa = vec![3, 1, 0, 1];
        rsa.extend([0x00, 0x80]);
        rsa.extend(vec![0xab; 255]);
        assert_eq!(key_size_bits(8, &rsa), Some(2048));

        let mut long_exponent = vec![0, 0, 3, 1, 0, 1, 0x7f];
        long_exponent.extend(vec![0xff; 127]);
        assert_eq!(key_size_bits(5, &long_exponent), Some(1023));

        assert_eq!(key_size_bits(8, &[]), None);
        assert_eq!(key_size_bits(8, &[0, 1]), None);
        assert_eq!(key_size_bits(8, &[3, 1, 0, 1]), None);
        assert_eq!(key_size_bits(8, &[1, 3, 0, 0]), None);
        assert_eq!(key_size_bits(13, &[0; 64]), Some(256));
        assert_eq!(key_size_bits(15, &[0; 32]), Some(256));
        assert_eq!(key_size_bits(14, &[0; 96]), Some(384));
        assert_eq!(key_size_bits(16, &[0; 57]), Some(456));
        assert_eq!(key_size_bits(253, &[0; 57]), None);
    }

    #[test]
    fn labels_cover_every_state() {
        let statuses = [
            DnssecStatus::Signed,
            DnssecStatus::Unsigned,
            DnssecStatus::DnskeyWithoutDs,
            DnssecStatus::DsWithoutDnskey,
            DnssecStatus::Inconclusive,
            DnssecStatus::NotApplicable,
        ];
        let labels: Vec<&str> = statuses.into_iter().map(DnssecStatus::label).collect();
        assert_eq!(
            labels,
            [
                "signed",
                "unsigned",
                "DNSKEY without DS at the parent",
                "DS without DNSKEY at the apex",
                "inconclusive",
                "not applicable"
            ]
        );
        let validations = [
            DnssecValidation::Secure,
            DnssecValidation::Insecure,
            DnssecValidation::Bogus,
            DnssecValidation::Indeterminate,
            DnssecValidation::NotPerformed,
        ];
        let labels: Vec<&str> = validations
            .into_iter()
            .map(DnssecValidation::label)
            .collect();
        assert_eq!(
            labels,
            [
                "secure",
                "insecure",
                "bogus",
                "indeterminate",
                "not performed"
            ]
        );
        assert_eq!(
            serde_json::to_value(DnssecStatus::DnskeyWithoutDs).unwrap(),
            "dnskey_without_ds"
        );
    }

    #[derive(Clone)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Captured {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    fn json_events(buffer: &Captured) -> Vec<serde_json::Value> {
        String::from_utf8(buffer.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn assessment_and_lookup_failures_emit_structured_events() {
        let buffer = Captured(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(buffer.clone())
            .finish();
        let _guard = crate::test_tracing::set_subscriber(subscriber);
        let source = FakeSource {
            apexes: vec!["example.com"],
            dnskey_error: Some("dns_timeout"),
            ..Default::default()
        };
        assess(&source, "example.com").await;

        let events = json_events(&buffer);
        let failure = events
            .iter()
            .find(|event| event["fields"]["event_name"] == LOOKUP_FAILED_EVENT)
            .expect("lookup failure event");
        assert_eq!(failure["level"], "WARN");
        assert_eq!(failure["fields"]["record_type"], "DNSKEY");
        assert_eq!(failure["fields"]["error_code"], "dns_timeout");
        assert_eq!(failure["fields"]["zone"], "example.com");
        let completed = events
            .iter()
            .find(|event| event["fields"]["event_name"] == ASSESSMENT_EVENT)
            .expect("completion event");
        assert_eq!(completed["level"], "DEBUG");
        assert_eq!(completed["fields"]["status"], "inconclusive");
        assert!(completed["fields"]["duration_ms"].is_number());
    }
}
