pub(crate) mod endpoints;
pub mod mx;

use crate::certificates::endpoint_leaves::{EndpointLeafFingerprints, changed_endpoints};
use crate::scanner::{CertificateAnalysisResult, ScanResults};
use crate::{Result, TlsError};
use endpoints::{AggregateChanges, endpoint_changes, push_endpoint_change};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FindingChange {
    pub finding_id: String,
    pub previous_status: Option<String>,
    pub current_status: Option<String>,
    pub previous_severity: Option<String>,
    pub current_severity: Option<String>,
}

/// A certificate property that differs between two scans, e.g. the chain
/// becoming untrusted or a renewed intermediate behind the same leaf.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CertificateChange {
    pub field: String,
    pub previous: Option<String>,
    pub current: Option<String>,
}

/// An address of a multi-IP scan whose certificate changed in a way the
/// representative chain does not show: its leaf was replaced on its own (the
/// rule of `--compare` `certificate_diff.endpoint_changes`), or its
/// validation, chain, revocation or trust changed other than the
/// representative chain's did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EndpointCertificateChange {
    pub endpoint: String,
    /// The address's leaf fingerprint in the earlier scan; `None` when that
    /// scan did not reach the address.
    pub previous_fingerprint: Option<String>,
    /// `None` for a chain served for another key type (`RSA`,
    /// `<address> RSA`) that the later scan no longer serves.
    pub current_fingerprint: Option<String>,
    /// The address's certificate changes besides those of the representative
    /// chain (`certificate_changes`); empty for an address the earlier scan
    /// did not reach.
    pub changes: Vec<CertificateChange>,
}

/// An address of a multi-IP scan, reached by both scans, whose protocols,
/// cipher suites or grade changed. The aggregate is worst-case (a deprecated
/// protocol or a suite counts when any address offers it, TLS 1.2/1.3 only
/// when every address does, the grade is the worst address's), so a change
/// on one backend that another backend already masks does not show in it.
/// A change every such address made the way the aggregate did is reported
/// once, in the aggregate sections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointChange {
    pub endpoint: String,
    pub protocols: SetDiff,
    pub ciphers: SetDiff,
    /// The address's grade in each scan, set only when it changed.
    pub previous_rating: Option<RatingSnapshot>,
    pub current_rating: Option<RatingSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatingSnapshot {
    pub grade: String,
    pub score: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanDiff {
    pub target: String,
    pub protocols: SetDiff,
    pub ciphers: SetDiff,
    pub findings: Vec<FindingChange>,
    pub previous_certificate_fingerprint: Option<String>,
    pub current_certificate_fingerprint: Option<String>,
    /// The representative chain moved to another chain the target already
    /// served (a backend the later scan did not reach, a tie between
    /// chains, a dual-certificate default that switched key type): the
    /// fingerprints differ but no certificate changed, and each endpoint is
    /// compared on its own instead.
    pub representative_chain_switched: bool,
    pub certificate_changes: Vec<CertificateChange>,
    /// Addresses of a multi-IP scan (`scanned_ips`) whose certificate
    /// changed on its own; the representative chain is the most common one,
    /// so a single backend's change does not show in it.
    pub endpoint_certificate_changes: Vec<EndpointCertificateChange>,
    /// Addresses of a multi-IP scan whose protocols, cipher suites or grade
    /// changed in a way the worst-case aggregate does not show. Only
    /// addresses both scans reached are compared: whatever a new address
    /// adds (a protocol, a suite, a worse grade) shows in the aggregate.
    pub endpoint_changes: Vec<EndpointChange>,
    pub previous_rating: Option<RatingSnapshot>,
    pub current_rating: Option<RatingSnapshot>,
    /// Sections only one of the scans measured (`protocols`, `ciphers`,
    /// `findings`, `certificate`, `rating`), e.g. a `-p` baseline against a
    /// full scan, and protocols one of the scans could not establish:
    /// `protocols.<P>` for an inconclusive protocol test and `ciphers.<P>`
    /// for a cipher list that is inconclusive or left incomplete by failed
    /// probes, and `certificate.revocation` when the revocation statuses
    /// differ but one scan settled none (NotChecked, Unknown, Error, absent),
    /// and `findings.<id>` for a finding one scan did not settle
    /// (inconclusive or a potential exposure).
    /// The same per address of a multi-IP scan carry ` on <address>`
    /// (`protocols on 192.0.2.1`, `ciphers.TLS12 on 192.0.2.1`).
    /// Their absence on one side is not evidence of drift, so they are left
    /// out of the comparison and listed here instead.
    pub not_compared: Vec<String>,
}

impl ScanDiff {
    pub fn compare(previous: &ScanResults, current: &ScanResults) -> Result<Self> {
        // Host names are case-insensitive (RFC 4343): `Example.com:443` and
        // `example.com:443` are the same endpoint.
        if !previous.target.eq_ignore_ascii_case(&current.target) {
            return Err(TlsError::InvalidInput {
                message: format!(
                    "Cannot compare different targets: '{}' and '{}'",
                    previous.target, current.target
                ),
            });
        }

        let mut not_compared = Vec::new();
        let mut measured_by_both = |section: &str, previous: bool, current: bool| {
            if previous != current {
                #[rustfmt::skip]
                tracing::debug!(event_name = "scan_diff.section_not_compared", section, outcome = "measured_by_one_scan", "A section was measured by only one scan; not compared");
                not_compared.push(section.to_string());
            }
            previous && current
        };
        let protocols_compared = measured_by_both(
            "protocols",
            !previous.protocols.is_empty(),
            !current.protocols.is_empty(),
        );
        let ciphers_compared = measured_by_both(
            "ciphers",
            !previous.ciphers.is_empty(),
            !current.ciphers.is_empty(),
        );
        let findings_compared = measured_by_both(
            "findings",
            !previous.vulnerabilities.is_empty(),
            !current.vulnerabilities.is_empty(),
        );
        measured_by_both(
            "certificate",
            previous.certificate_chain.is_some(),
            current.certificate_chain.is_some(),
        );
        // The ratings are reported either way; only two assessed ratings
        // that differ are drift. A rating not assessed (Unverified: no
        // certificate, or no cipher suite enumerated) is not a grade.
        let assessed = |results: &ScanResults| {
            results
                .ssl_rating()
                .is_some_and(|rating| rating.grade != crate::rating::grader::Grade::Unverified)
        };
        measured_by_both("rating", assessed(previous), assessed(current));

        // The previous chain the current representative is compared with:
        // when the representative only moved to another chain the target
        // already served, that chain as the previous scan saw it.
        let representative_chain_switched = representative_chain_switched(previous, current);
        let previous_representative = if representative_chain_switched {
            served_chain_like(previous, current)
        } else {
            previous.certificate_chain.as_ref()
        };
        if let (Some(previous), Some(current)) =
            (previous_representative, &current.certificate_chain)
            && !revocation_compared(previous, current)
        {
            #[rustfmt::skip]
            tracing::debug!(event_name = "scan_diff.revocation_not_compared", outcome = "revocation_not_settled", "A scan settled no revocation status; revocation not compared");
            not_compared.push("certificate.revocation".to_string());
        }

        // An inconclusive protocol test or a cipher list with failed probes
        // says nothing about what the server supports.
        let uncertain_protocols: BTreeSet<String> = inconclusive_protocols(previous)
            .union(&inconclusive_protocols(current))
            .cloned()
            .collect();
        let uncertain_ciphers: BTreeSet<String> = incomplete_cipher_lists(previous)
            .union(&incomplete_cipher_lists(current))
            .cloned()
            .chain(uncertain_protocols.iter().cloned())
            .collect();
        for (section, compared, uncertain) in [
            ("protocols", protocols_compared, &uncertain_protocols),
            ("ciphers", ciphers_compared, &uncertain_ciphers),
        ] {
            if compared && !uncertain.is_empty() {
                #[rustfmt::skip]
                tracing::debug!(event_name = "scan_diff.protocols_not_compared", section, protocol_count = uncertain.len(), outcome = "inconclusive_or_incomplete", "Protocols one scan could not establish; not compared");
                not_compared.extend(
                    uncertain
                        .iter()
                        .map(|protocol| format!("{section}.{protocol}")),
                );
            }
        }

        let certificate_changes = match (previous_representative, &current.certificate_chain) {
            (Some(previous), Some(current)) => certificate_changes(previous, current),
            _ => Vec::new(),
        };
        let endpoint_certificate_changes =
            endpoint_certificate_changes(previous, current, &certificate_changes);
        let protocol_diff = compared_set(
            protocols_compared,
            protocols(previous, &uncertain_protocols),
            protocols(current, &uncertain_protocols),
        );
        let cipher_diff = compared_set(
            ciphers_compared,
            ciphers(previous, &uncertain_ciphers),
            ciphers(current, &uncertain_ciphers),
        );
        let previous_rating = rating(previous);
        let current_rating = rating(current);
        let aggregate = AggregateChanges {
            protocols: &protocol_diff,
            ciphers: &cipher_diff,
            protocols_compared,
            ciphers_compared,
            rating: rating_change(&previous_rating, &current_rating),
        };
        let findings = if findings_compared {
            finding_changes(previous, current, &mut not_compared)
        } else {
            Vec::new()
        };
        let endpoint_changes = endpoint_changes(previous, current, &aggregate, &mut not_compared);

        Ok(Self {
            target: current.target.clone(),
            protocols: protocol_diff,
            ciphers: cipher_diff,
            findings,
            previous_certificate_fingerprint: certificate_fingerprint(previous),
            current_certificate_fingerprint: certificate_fingerprint(current),
            representative_chain_switched,
            certificate_changes,
            endpoint_certificate_changes,
            endpoint_changes,
            previous_rating,
            current_rating,
            not_compared,
        })
    }

    fn compared(&self, section: &str) -> bool {
        !self.not_compared.iter().any(|skipped| skipped == section)
    }

    fn certificate_fingerprint_changed(&self) -> bool {
        self.compared("certificate")
            && !self.representative_chain_switched
            && self.previous_certificate_fingerprint != self.current_certificate_fingerprint
    }

    /// Both ratings when they differ; a rating only one scan has is not
    /// compared (it is listed in `not_compared`).
    fn rating_change(&self) -> Option<(&RatingSnapshot, &RatingSnapshot)> {
        rating_change(&self.previous_rating, &self.current_rating)
    }

    pub fn has_changes(&self) -> bool {
        !self.protocols.added.is_empty()
            || !self.protocols.removed.is_empty()
            || !self.ciphers.added.is_empty()
            || !self.ciphers.removed.is_empty()
            || !self.findings.is_empty()
            || self.certificate_fingerprint_changed()
            || !self.certificate_changes.is_empty()
            || !self.endpoint_certificate_changes.is_empty()
            || !self.endpoint_changes.is_empty()
            || self.rating_change().is_some()
    }

    pub fn to_terminal(&self) -> String {
        let not_compared = (!self.not_compared.is_empty()).then(|| {
            format!(
                "Not compared (missing or inconclusive in one scan): {}",
                self.not_compared.join(", ")
            )
        });
        let header = if self.has_changes() {
            format!("Scan drift detected for {}", self.target)
        } else {
            format!("No scan drift detected for {}", self.target)
        };
        let mut lines = vec![header];
        lines.extend(self.change_lines());
        lines.extend(not_compared);
        lines.join("\n")
    }

    /// One line per change, without the heading and the `not_compared`
    /// line; `--mx` diffs prefix them with the MX host.
    pub(crate) fn change_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        push_set(&mut lines, "Protocols added", &self.protocols.added);
        push_set(&mut lines, "Protocols removed", &self.protocols.removed);
        push_set(&mut lines, "Ciphers added", &self.ciphers.added);
        push_set(&mut lines, "Ciphers removed", &self.ciphers.removed);
        for finding in &self.findings {
            lines.push(format!(
                "Finding {}: {} -> {}",
                finding.finding_id,
                finding.previous_status.as_deref().unwrap_or("missing"),
                finding.current_status.as_deref().unwrap_or("missing")
            ));
        }
        if self.certificate_fingerprint_changed() {
            lines.push("Certificate fingerprint changed".to_string());
        }
        for change in &self.certificate_changes {
            lines.push(format!(
                "Certificate {}: {} -> {}",
                change.field,
                change.previous.as_deref().unwrap_or("missing"),
                change.current.as_deref().unwrap_or("missing")
            ));
        }
        for endpoint in &self.endpoint_certificate_changes {
            push_endpoint_certificate_change(&mut lines, endpoint);
        }
        if let Some((previous, current)) = self.rating_change() {
            lines.push(format!("Rating: {}", rating_transition(previous, current)));
        }
        for endpoint in &self.endpoint_changes {
            push_endpoint_change(&mut lines, endpoint);
        }
        lines
    }
}

/// Supported protocols, leaving out those in `skip`.
fn protocols(results: &ScanResults, skip: &BTreeSet<String>) -> BTreeSet<String> {
    results
        .protocols
        .iter()
        .filter(|result| result.supported)
        .map(|result| format!("{:?}", result.protocol))
        .filter(|protocol| !skip.contains(protocol))
        .collect()
}

fn inconclusive_protocols(results: &ScanResults) -> BTreeSet<String> {
    results
        .protocols
        .iter()
        .filter(|result| result.inconclusive)
        .map(|result| format!("{:?}", result.protocol))
        .collect()
}

/// Protocols whose cipher list may be missing suites (failed probes).
fn incomplete_cipher_lists(results: &ScanResults) -> BTreeSet<String> {
    results
        .ciphers
        .iter()
        .filter(|(_, summary)| summary.failed_probes > 0)
        .map(|(protocol, _)| format!("{protocol:?}"))
        .collect()
}

/// Accepted cipher suites as `<protocol>:<suite>`, leaving out the
/// protocols in `skip`.
fn ciphers(results: &ScanResults, skip: &BTreeSet<String>) -> BTreeSet<String> {
    results
        .ciphers
        .iter()
        .filter(|(protocol, _)| !skip.contains(&format!("{protocol:?}")))
        .flat_map(|(protocol, summary)| {
            summary
                .supported_ciphers
                .iter()
                .map(move |cipher| format!("{:?}:{}", protocol, cipher.iana_name))
        })
        .collect()
}

/// Findings whose status or severity differs. A finding a scan did not
/// settle (inconclusive, or a potential exposure: a probe that could not
/// finish, such as one a blocking backend turned away) says nothing about
/// the server, as an inconclusive protocol test does not, so it is listed
/// in `not_compared` as `findings.<id>` instead, as the database history
/// leaves unsettled checks out.
fn finding_changes(
    previous: &ScanResults,
    current: &ScanResults,
    not_compared: &mut Vec<String>,
) -> Vec<FindingChange> {
    let unsettled: BTreeSet<&str> = unsettled_findings(previous)
        .union(&unsettled_findings(current))
        .copied()
        .collect();
    if !unsettled.is_empty() {
        #[rustfmt::skip]
        tracing::debug!(event_name = "scan_diff.findings_not_compared", finding_count = unsettled.len(), outcome = "unsettled", "Findings one scan did not settle; not compared");
        not_compared.extend(unsettled.iter().map(|id| format!("findings.{id}")));
    }
    let snapshot = |results: &ScanResults| {
        results
            .vulnerabilities
            .iter()
            .filter(|finding| !unsettled.contains(finding.finding_id()))
            .map(|finding| {
                (
                    finding.finding_id().to_string(),
                    (
                        finding.status().as_str().to_string(),
                        format!("{:?}", finding.severity).to_ascii_lowercase(),
                    ),
                )
            })
            .collect::<BTreeMap<_, _>>()
    };
    let previous = snapshot(previous);
    let current = snapshot(current);
    previous
        .keys()
        .chain(current.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter_map(|finding_id| {
            let before = previous.get(finding_id);
            let after = current.get(finding_id);
            (before != after).then(|| FindingChange {
                finding_id: finding_id.clone(),
                previous_status: before.map(|value| value.0.clone()),
                current_status: after.map(|value| value.0.clone()),
                previous_severity: before.map(|value| value.1.clone()),
                current_severity: after.map(|value| value.1.clone()),
            })
        })
        .collect()
}

/// Finding IDs the scan did not settle: no result confirmed the
/// vulnerability, and not every result ended not vulnerable or not
/// applicable (the rule the database history applies).
fn unsettled_findings(results: &ScanResults) -> BTreeSet<&'static str> {
    use crate::vulnerabilities::FindingStatus;
    let mut settled: BTreeMap<&'static str, (bool, bool)> = BTreeMap::new();
    for finding in &results.vulnerabilities {
        let status = finding.status();
        let (confirmed, all_clean) = settled.entry(finding.finding_id()).or_insert((false, true));
        *confirmed |= status == FindingStatus::ConfirmedVulnerable;
        *all_clean &= matches!(
            status,
            FindingStatus::NotVulnerable | FindingStatus::NotApplicable
        );
    }
    settled
        .into_iter()
        .filter(|(_, (confirmed, all_clean))| !confirmed && !all_clean)
        .map(|(id, _)| id)
        .collect()
}

fn certificate_fingerprint(results: &ScanResults) -> Option<String> {
    results
        .certificate_chain
        .as_ref()
        .and_then(leaf_fingerprint)
        .map(str::to_string)
}

fn leaf_fingerprint(certificate: &CertificateAnalysisResult) -> Option<&str> {
    certificate
        .chain
        .leaf()
        .and_then(|leaf| leaf.fingerprint_sha256.as_deref())
}

/// The certificates a scan observed besides its representative chain, named
/// as the database names them: each chain served for another key type
/// (`RSA`), each successfully scanned address of a multi-IP scan (by
/// address) and the other key types' chains of each address (`<address>
/// RSA`); empty for a single-address scan of a server with one certificate.
fn endpoint_certificates(results: &ScanResults) -> BTreeMap<String, &CertificateAnalysisResult> {
    let addresses = reached_endpoints(results);
    let mut endpoints = BTreeMap::new();
    if addresses.is_empty() {
        for chain in &results.additional_certificate_chains {
            endpoints.insert(chain.key_type.clone(), &chain.analysis);
        }
    }
    for (address, scan) in addresses {
        for chain in &scan.additional_certificate_chains {
            endpoints.insert(format!("{address} {}", chain.key_type), &chain.analysis);
        }
        if let Some(certificate) = scan.certificate_chain.as_ref() {
            endpoints.insert(address, certificate);
        }
    }
    endpoints
}

/// The chains of another key type a scan could not ask for (the key type's
/// probe failed), named as [`endpoint_certificates`] names chains: `RSA`, or
/// `<address> RSA` for each successfully scanned address.
fn unprobed_chains(results: &ScanResults) -> BTreeSet<String> {
    let addresses = reached_endpoints(results);
    if addresses.is_empty() {
        return results
            .unprobed_certificate_key_types
            .iter()
            .cloned()
            .collect();
    }
    addresses
        .into_iter()
        .flat_map(|(address, scan)| {
            scan.unprobed_certificate_key_types
                .iter()
                .map(move |key_type| format!("{address} {key_type}"))
        })
        .collect()
}

/// Whether the representative chain only moved to another chain the target
/// already served ([`crate::certificates::endpoint_leaves::representative_switched`]).
fn representative_chain_switched(previous: &ScanResults, current: &ScanResults) -> bool {
    let previous_endpoints = endpoint_certificates(previous);
    let current_endpoints = endpoint_certificates(current);
    let (previous_unprobed, current_unprobed) =
        (unprobed_chains(previous), unprobed_chains(current));
    crate::certificates::endpoint_leaves::representative_switched(
        &leaf_fingerprints(previous, &previous_endpoints, &previous_unprobed),
        &leaf_fingerprints(current, &current_endpoints, &current_unprobed),
    )
}

/// The chain of `previous` (an endpoint's) with the leaf `current`'s
/// representative chain has; called once the representative switched, so
/// one exists.
fn served_chain_like<'a>(
    previous: &'a ScanResults,
    current: &ScanResults,
) -> Option<&'a CertificateAnalysisResult> {
    let leaf = current
        .certificate_chain
        .as_ref()
        .and_then(leaf_fingerprint);
    endpoint_certificates(previous)
        .into_values()
        .find(|chain| leaf_fingerprint(chain) == leaf)
}

/// The results of each successfully scanned address of a multi-IP scan, by
/// address; empty for a single-address scan.
pub(crate) fn reached_endpoints(results: &ScanResults) -> BTreeMap<String, &ScanResults> {
    results
        .scan_metadata
        .scanned_ips
        .iter()
        .filter(|scan| scan.error.is_none())
        .map(|scan| (scan.ip.to_string(), &scan.results))
        .collect()
}

/// The leaf fingerprints of a scan, for the endpoint rule `--compare`
/// applies too; an address whose leaf has no fingerprint is left out.
fn leaf_fingerprints<'a>(
    results: &'a ScanResults,
    endpoints: &'a BTreeMap<String, &CertificateAnalysisResult>,
    unprobed: &'a BTreeSet<String>,
) -> EndpointLeafFingerprints<'a> {
    EndpointLeafFingerprints {
        representative: results
            .certificate_chain
            .as_ref()
            .and_then(leaf_fingerprint),
        endpoints: endpoints
            .iter()
            .filter_map(|(endpoint, certificate)| {
                Some((endpoint.as_str(), leaf_fingerprint(certificate)?))
            })
            .collect(),
        unprobed: unprobed.iter().map(String::as_str).collect(),
    }
}

/// Addresses whose certificate changed on their own: a leaf replaced by the
/// rule `--compare` applies ([`changed_endpoints`]), or certificate changes
/// of an address both scans reached that the representative chain did not
/// undergo (`representative_changes`), so a change on every backend is
/// reported once.
fn endpoint_certificate_changes(
    previous: &ScanResults,
    current: &ScanResults,
    representative_changes: &[CertificateChange],
) -> Vec<EndpointCertificateChange> {
    let previous_endpoints = endpoint_certificates(previous);
    let current_endpoints = endpoint_certificates(current);
    let (previous_unprobed, current_unprobed) =
        (unprobed_chains(previous), unprobed_chains(current));
    let previous_leaves = leaf_fingerprints(previous, &previous_endpoints, &previous_unprobed);
    let current_leaves = leaf_fingerprints(current, &current_endpoints, &current_unprobed);
    let leaf_changes = changed_endpoints(&previous_leaves, &current_leaves);
    let replaced: BTreeSet<&str> = leaf_changes.changed.into_iter().collect();
    let mut changes: Vec<EndpointCertificateChange> = current_leaves
        .endpoints
        .iter()
        .filter_map(|(endpoint, fingerprint)| {
            let before = previous_endpoints.get(*endpoint);
            let changes: Vec<CertificateChange> = before
                .map_or_else(Vec::new, |before| {
                    certificate_changes(before, current_endpoints[*endpoint])
                })
                .into_iter()
                .filter(|change| !representative_changes.contains(change))
                .collect();
            (replaced.contains(endpoint) || !changes.is_empty()).then(|| {
                EndpointCertificateChange {
                    endpoint: endpoint.to_string(),
                    previous_fingerprint: before
                        .and_then(|before| leaf_fingerprint(before))
                        .map(str::to_string),
                    current_fingerprint: Some(fingerprint.to_string()),
                    changes,
                }
            })
        })
        .collect();
    changes.extend(leaf_changes.removed.into_iter().map(|endpoint| {
        EndpointCertificateChange {
            endpoint: endpoint.to_string(),
            previous_fingerprint: previous_leaves
                .endpoints
                .get(endpoint)
                .map(|leaf| leaf.to_string()),
            current_fingerprint: None,
            changes: Vec::new(),
        }
    }));
    changes
}

/// Security-relevant certificate state other than the leaf fingerprint:
/// validation verdicts, issue types, the full chain, revocation and
/// per-platform trust. Issue descriptions are left out because they embed
/// run-dependent text such as "expires in N days".
fn certificate_snapshot(certificate: &CertificateAnalysisResult) -> BTreeMap<&'static str, String> {
    let validation = &certificate.validation;
    let mut snapshot = BTreeMap::from([
        ("valid", validation.valid.to_string()),
        (
            "trust_chain_valid",
            validation.trust_chain_valid.to_string(),
        ),
        ("hostname_match", validation.hostname_match.to_string()),
        ("not_expired", validation.not_expired.to_string()),
        ("signature_valid", validation.signature_valid.to_string()),
        (
            "issues",
            validation
                .issues
                .iter()
                .map(|issue| format!("{:?}", issue.issue_type))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
                .join(","),
        ),
        (
            "chain",
            certificate
                .chain
                .certificates
                .iter()
                .map(|cert| cert.fingerprint_sha256.as_deref().unwrap_or("unknown"))
                .collect::<Vec<_>>()
                .join(","),
        ),
    ]);
    if let Some(trusted_ca) = &validation.trusted_ca {
        snapshot.insert("trusted_ca", trusted_ca.clone());
    }
    if let Some(revocation) = &certificate.revocation {
        snapshot.insert("revocation", format!("{:?}", revocation.status));
    }
    if let Some(platform_trust) = &validation.platform_trust {
        snapshot.insert(
            "platform_trust",
            platform_trust
                .platform_status
                .iter()
                .map(|(platform, status)| format!("{platform:?}={}", status.trusted))
                .collect::<Vec<_>>()
                .join(","),
        );
    }
    snapshot
}

/// The leaf's revocation status when the scan settled one. NotChecked (no
/// `--phone-out`), Unknown and Error say nothing about the certificate, as
/// in `--changes` history comparisons, so they are not compared.
fn settled_revocation(
    certificate: &CertificateAnalysisResult,
) -> Option<crate::certificates::revocation::RevocationStatus> {
    use crate::certificates::revocation::RevocationStatus;
    certificate
        .revocation
        .as_ref()
        .map(|revocation| revocation.status)
        .filter(|status| matches!(status, RevocationStatus::Good | RevocationStatus::Revoked))
}

/// False when the two scans report different revocation statuses but at
/// least one of them did not settle the status: that pair is not drift.
fn revocation_compared(
    previous: &CertificateAnalysisResult,
    current: &CertificateAnalysisResult,
) -> bool {
    let status = |certificate: &CertificateAnalysisResult| {
        certificate
            .revocation
            .as_ref()
            .map(|revocation| revocation.status)
    };
    status(previous) == status(current)
        || (settled_revocation(previous).is_some() && settled_revocation(current).is_some())
}

fn certificate_changes(
    previous: &CertificateAnalysisResult,
    current: &CertificateAnalysisResult,
) -> Vec<CertificateChange> {
    // A revocation status one scan did not settle is listed in
    // `not_compared` instead (see `revocation_compared`).
    let compare_revocation = revocation_compared(previous, current);
    let previous = certificate_snapshot(previous);
    let current = certificate_snapshot(current);
    previous
        .keys()
        .chain(current.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|field| compare_revocation || **field != "revocation")
        .filter_map(|field| {
            let before = previous.get(field);
            let after = current.get(field);
            (before != after).then(|| CertificateChange {
                field: field.to_string(),
                previous: before.cloned(),
                current: after.cloned(),
            })
        })
        .collect()
}

/// Both ratings when they differ; a rating only one scan has, or one that
/// was not assessed (Unverified: the scan retrieved no certificate or
/// enumerated no cipher suite), is not compared, as SSL Labs gives an
/// assessment that could not finish no grade.
fn rating_change<'a>(
    previous: &'a Option<RatingSnapshot>,
    current: &'a Option<RatingSnapshot>,
) -> Option<(&'a RatingSnapshot, &'a RatingSnapshot)> {
    let unverified = crate::rating::grader::Grade::Unverified.to_string();
    match (previous, current) {
        (Some(previous), Some(current))
            if previous != current
                && previous.grade != unverified
                && current.grade != unverified =>
        {
            Some((previous, current))
        }
        _ => None,
    }
}

fn rating_transition(previous: &RatingSnapshot, current: &RatingSnapshot) -> String {
    format!(
        "{} ({}) -> {} ({})",
        previous.grade, previous.score, current.grade, current.score
    )
}

fn rating(results: &ScanResults) -> Option<RatingSnapshot> {
    results.ssl_rating().map(|rating| RatingSnapshot {
        grade: rating.grade.to_string(),
        score: rating.score,
    })
}

/// The difference of a section both scans measured; empty otherwise.
fn compared_set(compared: bool, previous: BTreeSet<String>, current: BTreeSet<String>) -> SetDiff {
    if compared {
        set_diff(previous, current)
    } else {
        SetDiff {
            added: Vec::new(),
            removed: Vec::new(),
        }
    }
}

fn set_diff(previous: BTreeSet<String>, current: BTreeSet<String>) -> SetDiff {
    SetDiff {
        added: current.difference(&previous).cloned().collect(),
        removed: previous.difference(&current).cloned().collect(),
    }
}

fn push_endpoint_certificate_change(lines: &mut Vec<String>, change: &EndpointCertificateChange) {
    let endpoint = &change.endpoint;
    match (&change.previous_fingerprint, &change.current_fingerprint) {
        (None, Some(current))
            if crate::certificates::endpoint_leaves::key_type_chain_base(endpoint).is_some() =>
        {
            lines.push(format!(
                "{endpoint} certificate chain now served: {current}"
            ));
        }
        (None, Some(current)) => lines.push(format!(
            "Certificate on {endpoint} (not reached by the previous scan): {current}"
        )),
        (Some(previous), None) => lines.push(format!(
            "{endpoint} certificate chain no longer served (was {previous})"
        )),
        (Some(previous), Some(current)) if previous != current => {
            lines.push(format!("Certificate fingerprint changed on {endpoint}"));
        }
        _ => {}
    }
    for field in &change.changes {
        lines.push(format!(
            "Certificate {} on {endpoint}: {} -> {}",
            field.field,
            field.previous.as_deref().unwrap_or("missing"),
            field.current.as_deref().unwrap_or("missing")
        ));
    }
}

fn push_set(lines: &mut Vec<String>, label: &str, values: &[String]) {
    if !values.is_empty() {
        lines.push(format!("{label}: {}", values.join(", ")));
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificates::parser::{CertificateChain, CertificateInfo};
    use crate::certificates::validator::ValidationResult;
    use crate::ciphers::CipherSuite;
    use crate::ciphers::tester::{CipherCounts, ProtocolCipherSummary};
    use crate::protocols::{Protocol, ProtocolTestResult};
    use crate::rating::grader::Grade;
    use crate::rating::scoring::RatingResult;
    use crate::scanner::{CertificateAnalysisResult, RatingResults};
    use crate::vulnerabilities::{Severity, VulnerabilityResult, VulnerabilityType};
    use std::collections::HashMap;

    fn test_protocol(protocol: Protocol, supported: bool) -> ProtocolTestResult {
        ProtocolTestResult {
            protocol,
            supported,
            inconclusive: false,
            preferred: false,
            ciphers_count: 0,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        }
    }

    fn test_cipher(name: &str) -> CipherSuite {
        CipherSuite {
            hexcode: "002f".to_string(),
            openssl_name: name.to_string(),
            iana_name: name.to_string(),
            protocol: "TLSv1.2".to_string(),
            key_exchange: "RSA".to_string(),
            authentication: "RSA".to_string(),
            encryption: "AES-128-CBC".to_string(),
            mac: "SHA256".to_string(),
            bits: 128,
            export: false,
        }
    }

    fn test_rating(grade: Grade, score: u8) -> RatingResults {
        RatingResults {
            ssl_rating: Some(RatingResult {
                grade,
                score,
                certificate_score: score,
                protocol_score: score,
                key_exchange_score: score,
                cipher_strength_score: score,
                warnings: Vec::new(),
            }),
        }
    }

    fn test_certificate(fingerprint: &str) -> CertificateAnalysisResult {
        CertificateAnalysisResult {
            sct_delivery: None,
            chain: CertificateChain {
                certificates: vec![CertificateInfo {
                    fingerprint_sha256: Some(fingerprint.to_string()),
                    ..Default::default()
                }],
                chain_length: 1,
                chain_size_bytes: 1,
            },
            validation: ValidationResult {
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
        }
    }

    #[test]
    fn unsettled_revocation_is_not_compared() {
        use crate::certificates::revocation::{
            RevocationMethod, RevocationResult, RevocationStatus,
        };
        let scan = |status: Option<RevocationStatus>| {
            let mut certificate = test_certificate("leaf");
            certificate.revocation = status.map(|status| RevocationResult {
                status,
                method: RevocationMethod::OCSP,
                details: String::new(),
                ocsp_stapling: false,
                ocsp_stapling_details: None,
                must_staple: false,
            });
            ScanResults {
                target: "example.com:443".to_string(),
                certificate_chain: Some(certificate),
                ..Default::default()
            }
        };
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        // A scan without --phone-out (NotChecked), a failed lookup (Error,
        // Unknown) or no revocation data says nothing about a change.
        for (previous, current) in [
            (
                Some(RevocationStatus::Good),
                Some(RevocationStatus::NotChecked),
            ),
            (
                Some(RevocationStatus::NotChecked),
                Some(RevocationStatus::Revoked),
            ),
            (Some(RevocationStatus::Good), Some(RevocationStatus::Error)),
            (
                Some(RevocationStatus::Unknown),
                Some(RevocationStatus::Good),
            ),
            (None, Some(RevocationStatus::Revoked)),
        ] {
            let diff = ScanDiff::compare(&scan(previous), &scan(current)).unwrap();
            assert!(!diff.has_changes(), "{previous:?} -> {current:?}");
            assert_eq!(diff.not_compared, ["certificate.revocation"]);
            assert!(diff.to_terminal().contains("Not compared"));
        }
        drop(guard);
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("\"event_name\":\"scan_diff.revocation_not_compared\""));
        assert!(logs.contains("\"level\":\"DEBUG\""));

        // Two unsettled statuses that agree, and two settled ones, are compared.
        for status in [None, Some(RevocationStatus::NotChecked)] {
            let diff = ScanDiff::compare(&scan(status), &scan(status)).unwrap();
            assert!(diff.not_compared.is_empty());
            assert!(!diff.has_changes());
        }
        let revoked = ScanDiff::compare(
            &scan(Some(RevocationStatus::Good)),
            &scan(Some(RevocationStatus::Revoked)),
        )
        .unwrap();
        assert!(revoked.not_compared.is_empty());
        assert!(
            revoked
                .to_terminal()
                .contains("Certificate revocation: Good -> Revoked")
        );
    }

    #[test]
    fn compare_ignores_runtime_but_reports_security_drift() {
        let previous = ScanResults {
            target: "example.com:443".to_string(),
            scan_time_ms: 10,
            protocols: vec![test_protocol(Protocol::TLS12, true)],
            vulnerabilities: vec![VulnerabilityResult {
                vuln_type: VulnerabilityType::Heartbleed,
                vulnerable: false,
                not_executed: false,
                inconclusive: false,
                details: "not vulnerable".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::Info,
            }],
            ..Default::default()
        };
        let current = ScanResults {
            target: previous.target.clone(),
            scan_time_ms: 99,
            protocols: vec![
                test_protocol(Protocol::TLS12, true),
                test_protocol(Protocol::TLS13, true),
            ],
            vulnerabilities: vec![VulnerabilityResult {
                vuln_type: VulnerabilityType::Heartbleed,
                vulnerable: true,
                not_executed: false,
                inconclusive: false,
                details: "confirmed".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::Critical,
            }],
            ..Default::default()
        };

        let diff = ScanDiff::compare(&previous, &current).unwrap();
        assert_eq!(diff.protocols.added, ["TLS13"]);
        assert_eq!(
            diff.findings[0].current_status.as_deref(),
            Some("confirmed_vulnerable")
        );
        assert!(diff.has_changes());
        let rendered = diff.to_terminal();
        assert!(!rendered.contains("Rating:"));

        let unchanged = ScanDiff::compare(
            &previous,
            &ScanResults {
                scan_time_ms: 20,
                ..previous.clone()
            },
        )
        .unwrap();
        assert!(!unchanged.has_changes());
        assert_eq!(
            unchanged.to_terminal(),
            "No scan drift detected for example.com:443"
        );
    }

    #[test]
    fn compare_reports_cipher_finding_certificate_and_rating_changes() {
        let mut previous_ciphers = HashMap::new();
        previous_ciphers.insert(
            Protocol::TLS12,
            ProtocolCipherSummary {
                protocol: Protocol::TLS12,
                supported_ciphers: vec![test_cipher("AES128-SHA")],
                server_ordered: false,
                cipher_order: crate::ciphers::tester::CipherOrder::Client,
                server_preference: Vec::new(),
                preferred_cipher: None,
                counts: CipherCounts::default(),
                avg_handshake_time_ms: None,
                failed_probes: 0,
            },
        );
        let mut current_ciphers = HashMap::new();
        current_ciphers.insert(
            Protocol::TLS13,
            ProtocolCipherSummary {
                protocol: Protocol::TLS13,
                supported_ciphers: vec![test_cipher("TLS_AES_128_GCM_SHA256")],
                server_ordered: false,
                cipher_order: crate::ciphers::tester::CipherOrder::Client,
                server_preference: Vec::new(),
                preferred_cipher: None,
                counts: CipherCounts::default(),
                avg_handshake_time_ms: None,
                failed_probes: 0,
            },
        );

        let previous = ScanResults {
            target: "example.com:443".to_string(),
            protocols: vec![
                test_protocol(Protocol::TLS12, true),
                test_protocol(Protocol::TLS10, false),
            ],
            ciphers: previous_ciphers,
            certificate_chain: Some(test_certificate("old-fingerprint")),
            vulnerabilities: vec![VulnerabilityResult {
                vuln_type: VulnerabilityType::Heartbleed,
                vulnerable: true,
                not_executed: false,
                inconclusive: false,
                details: "confirmed".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::High,
            }],
            rating: Some(test_rating(Grade::A, 95)),
            ..Default::default()
        };
        let current = ScanResults {
            target: previous.target.clone(),
            protocols: vec![test_protocol(Protocol::TLS13, true)],
            ciphers: current_ciphers,
            certificate_chain: Some(test_certificate("new-fingerprint")),
            vulnerabilities: vec![VulnerabilityResult {
                vuln_type: VulnerabilityType::Heartbleed,
                vulnerable: false,
                not_executed: false,
                inconclusive: false,
                details: "not vulnerable".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::Medium,
            }],
            rating: Some(test_rating(Grade::B, 75)),
            ..Default::default()
        };

        let diff = ScanDiff::compare(&previous, &current).unwrap();
        assert_eq!(diff.protocols.added, ["TLS13"]);
        assert_eq!(diff.protocols.removed, ["TLS12"]);
        assert_eq!(diff.ciphers.added, ["TLS13:TLS_AES_128_GCM_SHA256"]);
        assert_eq!(diff.ciphers.removed, ["TLS12:AES128-SHA"]);
        assert_eq!(diff.findings.len(), 1);
        assert_eq!(
            diff.findings[0].previous_status.as_deref(),
            Some("confirmed_vulnerable")
        );
        assert_eq!(
            diff.findings[0].current_status.as_deref(),
            Some("not_vulnerable")
        );
        assert_eq!(diff.findings[0].previous_severity.as_deref(), Some("high"));
        assert_eq!(diff.findings[0].current_severity.as_deref(), Some("medium"));
        assert_eq!(
            diff.previous_certificate_fingerprint.as_deref(),
            Some("old-fingerprint")
        );
        assert_eq!(
            diff.current_certificate_fingerprint.as_deref(),
            Some("new-fingerprint")
        );
        assert_eq!(diff.previous_rating.as_ref().unwrap().grade, "A");
        assert_eq!(diff.current_rating.as_ref().unwrap().score, 75);

        let rendered = diff.to_terminal();
        assert!(rendered.contains("Protocols added: TLS13"));
        assert!(rendered.contains("Ciphers removed: TLS12:AES128-SHA"));
        assert!(rendered.contains("Finding CR-TLS-HEARTBLEED-001:"));
        assert!(rendered.contains("Certificate fingerprint changed"));
        assert!(rendered.contains("Rating: A (95) -> B (75)"));
    }

    #[test]
    fn compare_reports_certificate_validation_drift_with_same_leaf() {
        use crate::certificates::revocation::{
            RevocationMethod, RevocationResult, RevocationStatus,
        };
        use crate::certificates::trust_stores::{
            PlatformTrustStatus, TrustStore, TrustValidationResult, ValidationDetails,
        };
        use crate::certificates::validator::{IssueSeverity, IssueType, ValidationIssue};
        use std::collections::BTreeMap;

        let mut previous_certificate = test_certificate("same-leaf");
        previous_certificate.revocation = Some(RevocationResult {
            status: RevocationStatus::Good,
            method: RevocationMethod::OCSP,
            details: "good".to_string(),
            ocsp_stapling: false,
            ocsp_stapling_details: None,
            must_staple: false,
        });
        let previous = ScanResults {
            target: "example.com:443".to_string(),
            certificate_chain: Some(previous_certificate),
            ..Default::default()
        };
        let mut certificate = test_certificate("same-leaf");
        certificate.chain.certificates.push(CertificateInfo {
            fingerprint_sha256: Some("new-intermediate".to_string()),
            ..Default::default()
        });
        certificate.validation.valid = false;
        certificate.validation.not_expired = false;
        certificate.validation.trusted_ca = Some("Example Root".to_string());
        certificate.validation.issues.push(ValidationIssue {
            severity: IssueSeverity::Critical,
            issue_type: IssueType::Expired,
            description: "expired".to_string(),
        });
        certificate.revocation = Some(RevocationResult {
            status: RevocationStatus::Revoked,
            method: RevocationMethod::OCSP,
            details: "revoked".to_string(),
            ocsp_stapling: false,
            ocsp_stapling_details: None,
            must_staple: false,
        });
        certificate.validation.platform_trust = Some(TrustValidationResult {
            platform_status: BTreeMap::from([(
                TrustStore::Mozilla,
                PlatformTrustStatus {
                    platform: TrustStore::Mozilla,
                    trusted: false,
                    trusted_root: None,
                    message: "untrusted".to_string(),
                    details: ValidationDetails {
                        chain_verified: false,
                        root_in_store: false,
                        signatures_valid: false,
                        trust_anchor: None,
                    },
                },
            )]),
            overall_trusted: false,
            trusted_count: 0,
            total_platforms: 1,
            per_certificate: Vec::new(),
        });
        let current = ScanResults {
            target: previous.target.clone(),
            certificate_chain: Some(certificate),
            ..Default::default()
        };

        let diff = ScanDiff::compare(&previous, &current).unwrap();
        assert_eq!(
            diff.previous_certificate_fingerprint,
            diff.current_certificate_fingerprint
        );
        assert!(diff.has_changes());
        let fields: Vec<&str> = diff
            .certificate_changes
            .iter()
            .map(|change| change.field.as_str())
            .collect();
        assert_eq!(
            fields,
            [
                "chain",
                "issues",
                "not_expired",
                "platform_trust",
                "revocation",
                "trusted_ca",
                "valid"
            ]
        );

        let rendered = diff.to_terminal();
        assert!(!rendered.contains("Certificate fingerprint changed"));
        assert!(rendered.contains("Certificate valid: true -> false"));
        assert!(rendered.contains("Certificate not_expired: true -> false"));
        assert!(rendered.contains("Certificate issues:  -> Expired"));
        assert!(rendered.contains("Certificate chain: same-leaf -> same-leaf,new-intermediate"));
        assert!(rendered.contains("Certificate revocation: Good -> Revoked"));
        assert!(rendered.contains("Certificate platform_trust: missing -> Mozilla=false"));

        let reverted = ScanDiff::compare(&current, &current).unwrap();
        assert!(reverted.certificate_changes.is_empty());
        assert!(!reverted.has_changes());

        let removed = ScanDiff::compare(
            &previous,
            &ScanResults {
                target: previous.target.clone(),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(removed.certificate_changes.is_empty());
        assert_eq!(removed.not_compared, ["certificate"]);
        assert!(!removed.has_changes());
    }

    #[test]
    fn compare_skips_sections_only_one_scan_measured() {
        let mut ciphers = HashMap::new();
        ciphers.insert(
            Protocol::TLS12,
            ProtocolCipherSummary {
                protocol: Protocol::TLS12,
                supported_ciphers: vec![test_cipher("AES128-SHA")],
                server_ordered: false,
                cipher_order: crate::ciphers::tester::CipherOrder::Client,
                server_preference: Vec::new(),
                preferred_cipher: None,
                counts: CipherCounts::default(),
                avg_handshake_time_ms: None,
                failed_probes: 0,
            },
        );
        // A `-p` baseline against a full scan of the same, unchanged server.
        let protocols_only = ScanResults {
            target: "example.com:443".to_string(),
            protocols: vec![test_protocol(Protocol::TLS12, true)],
            ..Default::default()
        };
        let full = ScanResults {
            target: protocols_only.target.clone(),
            protocols: protocols_only.protocols.clone(),
            ciphers,
            certificate_chain: Some(test_certificate("leaf")),
            vulnerabilities: vec![VulnerabilityResult {
                vuln_type: VulnerabilityType::Heartbleed,
                vulnerable: false,
                not_executed: false,
                inconclusive: false,
                details: "not vulnerable".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::Info,
            }],
            rating: Some(test_rating(Grade::A, 90)),
            ..Default::default()
        };

        for (previous, current) in [(&protocols_only, &full), (&full, &protocols_only)] {
            let diff = ScanDiff::compare(previous, current).unwrap();
            assert!(!diff.has_changes(), "{diff:?}");
            assert!(diff.ciphers.added.is_empty() && diff.ciphers.removed.is_empty());
            assert!(diff.findings.is_empty());
            assert!(diff.certificate_changes.is_empty());
            assert_eq!(
                diff.not_compared,
                ["ciphers", "findings", "certificate", "rating"]
            );
            assert_eq!(
                diff.to_terminal(),
                "No scan drift detected for example.com:443\nNot compared (missing or inconclusive in one scan): ciphers, findings, certificate, rating"
            );
        }

        // Drift in a section both scans measured is still reported.
        let mut changed = protocols_only.clone();
        changed.protocols = vec![test_protocol(Protocol::TLS13, true)];
        let diff = ScanDiff::compare(&full, &changed).unwrap();
        assert!(diff.has_changes());
        let rendered = diff.to_terminal();
        assert!(rendered.contains("Protocols removed: TLS12"), "{rendered}");
        assert!(rendered.contains(
            "Not compared (missing or inconclusive in one scan): ciphers, findings, certificate, rating"
        ));
        assert!(!rendered.contains("Rating:"));
        assert!(!rendered.contains("Certificate fingerprint changed"));
    }

    #[test]
    fn a_rating_that_was_not_assessed_is_not_compared() {
        // Regression: a scan whose target went silent before its cipher
        // suites were enumerated (grade Unverified, "rating not assessed")
        // read as drift against the previous scan's B ("Rating: B (79) ->
        // Unverified (0)", exit 4), per address too.
        let rated = |grade, score| ScanResults {
            target: "example.com:443".to_string(),
            protocols: vec![test_protocol(Protocol::TLS12, true)],
            rating: Some(test_rating(grade, score)),
            ..Default::default()
        };
        let (graded, unverified) = (rated(Grade::B, 79), rated(Grade::Unverified, 0));
        for (previous, current) in [(&graded, &unverified), (&unverified, &graded)] {
            let diff = ScanDiff::compare(previous, current).unwrap();
            assert!(!diff.has_changes(), "{diff:?}");
            assert_eq!(diff.not_compared, ["rating"]);
            assert!(!diff.to_terminal().contains("Rating:"));
        }
        let diff = ScanDiff::compare(&graded, &rated(Grade::C, 60)).unwrap();
        assert!(diff.to_terminal().contains("Rating: B (79) -> C (60)"));

        use Protocol::TLS12;
        // The aggregate keeps its grade, so only the address could differ.
        let addresses = |grade| {
            multi_ip_backends(
                backend(&[TLS12], &[(TLS12, "A")], Some((Grade::B, 70))),
                &[
                    (
                        "192.0.2.1",
                        backend(&[TLS12], &[(TLS12, "A")], Some((Grade::B, 70))),
                    ),
                    ("192.0.2.2", backend(&[TLS12], &[(TLS12, "A")], Some(grade))),
                ],
            )
        };
        let diff = ScanDiff::compare(
            &addresses((Grade::A, 90)),
            &addresses((Grade::Unverified, 0)),
        )
        .unwrap();
        assert!(diff.endpoint_changes.is_empty(), "{diff:?}");
    }

    #[test]
    fn compare_reports_added_and_removed_findings() {
        let previous = ScanResults {
            target: "example.com:443".to_string(),
            vulnerabilities: vec![VulnerabilityResult {
                vuln_type: VulnerabilityType::Heartbleed,
                vulnerable: true,
                not_executed: false,
                inconclusive: false,
                details: "confirmed".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::Critical,
            }],
            ..Default::default()
        };
        let current = ScanResults {
            target: previous.target.clone(),
            rating: Some(test_rating(Grade::B, 75)),
            vulnerabilities: vec![VulnerabilityResult {
                vuln_type: VulnerabilityType::Ticketbleed,
                vulnerable: true,
                not_executed: false,
                inconclusive: false,
                details: "confirmed".to_string(),
                cve: None,
                cwe: None,
                severity: Severity::High,
            }],
            ..Default::default()
        };

        let diff = ScanDiff::compare(&previous, &current).unwrap();

        assert_eq!(diff.findings.len(), 2);
        let added = diff
            .findings
            .iter()
            .find(|finding| finding.finding_id == "CR-TLS-TICKETBLEED-001")
            .unwrap();
        assert_eq!(added.previous_status, None);
        assert_eq!(
            added.current_status.as_deref(),
            Some("confirmed_vulnerable")
        );
        let removed = diff
            .findings
            .iter()
            .find(|finding| finding.finding_id == "CR-TLS-HEARTBLEED-001")
            .unwrap();
        assert_eq!(
            removed.previous_status.as_deref(),
            Some("confirmed_vulnerable")
        );
        assert_eq!(removed.current_status, None);

        let rendered = diff.to_terminal();
        assert!(
            rendered.contains("Finding CR-TLS-TICKETBLEED-001: missing -> confirmed_vulnerable")
        );
        assert!(
            rendered.contains("Finding CR-TLS-HEARTBLEED-001: confirmed_vulnerable -> missing")
        );
        assert!(!rendered.contains("Rating:"));
        assert!(rendered.contains("Not compared (missing or inconclusive in one scan): rating"));
    }

    #[test]
    fn compare_leaves_findings_one_scan_did_not_settle_out() {
        let finding = |vuln_type, vulnerable, inconclusive| VulnerabilityResult {
            vuln_type,
            vulnerable,
            not_executed: false,
            inconclusive,
            details: String::new(),
            cve: None,
            cwe: None,
            severity: Severity::High,
        };
        let previous = ScanResults {
            target: "example.com:443".to_string(),
            vulnerabilities: vec![
                finding(VulnerabilityType::Heartbleed, true, false),
                finding(VulnerabilityType::ROBOT, false, false),
                finding(VulnerabilityType::Ticketbleed, false, false),
            ],
            ..Default::default()
        };
        // A blocking backend turned the Heartbleed and ROBOT probes away:
        // inconclusive and a potential exposure say nothing about the server.
        let current = ScanResults {
            target: previous.target.clone(),
            vulnerabilities: vec![
                finding(VulnerabilityType::Heartbleed, false, true),
                finding(VulnerabilityType::ROBOT, true, true),
                finding(VulnerabilityType::Ticketbleed, true, false),
            ],
            ..Default::default()
        };

        let diff = ScanDiff::compare(&previous, &current).unwrap();

        assert_eq!(diff.findings.len(), 1, "{:?}", diff.findings);
        assert_eq!(diff.findings[0].finding_id, "CR-TLS-TICKETBLEED-001");
        assert_eq!(
            diff.not_compared,
            [
                "findings.CR-TLS-HEARTBLEED-001",
                "findings.CR-TLS-ROBOT-001"
            ]
        );
        let settled_twice = ScanDiff::compare(&current, &current).unwrap();
        assert!(!settled_twice.has_changes());
    }

    fn cipher_summary(
        protocol: Protocol,
        names: &[&str],
        failed_probes: usize,
    ) -> ProtocolCipherSummary {
        ProtocolCipherSummary {
            protocol,
            supported_ciphers: names.iter().map(|name| test_cipher(name)).collect(),
            server_ordered: false,
            cipher_order: crate::ciphers::tester::CipherOrder::Client,
            server_preference: Vec::new(),
            preferred_cipher: None,
            counts: CipherCounts::default(),
            avg_handshake_time_ms: None,
            failed_probes,
        }
    }

    #[test]
    fn compare_skips_inconclusive_protocols_and_incomplete_cipher_lists() {
        let previous = ScanResults {
            target: "example.com:443".to_string(),
            protocols: vec![
                test_protocol(Protocol::TLS10, true),
                test_protocol(Protocol::TLS12, true),
                test_protocol(Protocol::TLS13, true),
            ],
            ciphers: HashMap::from([
                (
                    Protocol::TLS10,
                    cipher_summary(Protocol::TLS10, &["AES128-SHA"], 0),
                ),
                (
                    Protocol::TLS12,
                    cipher_summary(Protocol::TLS12, &["AES128-SHA", "AES256-SHA"], 0),
                ),
                (
                    Protocol::TLS13,
                    cipher_summary(Protocol::TLS13, &["TLS_AES_128_GCM_SHA256"], 0),
                ),
            ]),
            ..Default::default()
        };
        // The same server under rate limiting: the TLS 1.0 test could not
        // finish and two TLS 1.2 suite probes failed.
        let mut tls10 = test_protocol(Protocol::TLS10, false);
        tls10.inconclusive = true;
        let current = ScanResults {
            target: previous.target.clone(),
            protocols: vec![
                tls10,
                test_protocol(Protocol::TLS12, true),
                test_protocol(Protocol::TLS13, true),
            ],
            ciphers: HashMap::from([
                (
                    Protocol::TLS12,
                    cipher_summary(Protocol::TLS12, &["AES128-SHA"], 2),
                ),
                (
                    Protocol::TLS13,
                    cipher_summary(Protocol::TLS13, &["TLS_AES_256_GCM_SHA384"], 0),
                ),
            ]),
            ..Default::default()
        };

        let diff = ScanDiff::compare(&previous, &current).unwrap();
        assert!(diff.protocols.removed.is_empty(), "{diff:?}");
        // Drift in a protocol both scans established is still reported.
        assert_eq!(diff.ciphers.added, ["TLS13:TLS_AES_256_GCM_SHA384"]);
        assert_eq!(diff.ciphers.removed, ["TLS13:TLS_AES_128_GCM_SHA256"]);
        assert_eq!(
            diff.not_compared,
            ["protocols.TLS10", "ciphers.TLS10", "ciphers.TLS12"]
        );
        assert!(
            diff.to_terminal().contains(
                "Not compared (missing or inconclusive in one scan): protocols.TLS10, ciphers.TLS10, ciphers.TLS12"
            )
        );
    }

    #[test]
    fn compare_rejects_different_targets() {
        let previous = ScanResults {
            target: "example.com:443".to_string(),
            ..Default::default()
        };
        let current = ScanResults {
            target: "other.example:443".to_string(),
            ..Default::default()
        };

        let differently_cased = ScanResults {
            target: "Example.COM:443".to_string(),
            ..Default::default()
        };
        let diff = ScanDiff::compare(&previous, &differently_cased).unwrap();
        assert!(!diff.has_changes());

        let error = ScanDiff::compare(&previous, &current)
            .expect_err("scan drift cannot compare different targets");
        assert!(
            error
                .to_string()
                .contains("Cannot compare different targets")
        );
    }

    /// A multi-IP scan whose aggregate carries the representative chain
    /// `representative` and whose addresses served `backends` (`None`: the
    /// address could not be scanned).
    fn multi_ip_scan(
        representative: CertificateAnalysisResult,
        backends: &[(&str, Option<CertificateAnalysisResult>)],
    ) -> ScanResults {
        let mut results = ScanResults {
            target: "example.com:443".to_string(),
            certificate_chain: Some(representative),
            ..Default::default()
        };
        results.scan_metadata.scanned_ips = backends
            .iter()
            .map(|(ip, certificate)| crate::utils::anycast::IpScanResult {
                ip: ip.parse().unwrap(),
                error: certificate.is_none().then(|| "timed out".to_string()),
                results: ScanResults {
                    target: "example.com:443".to_string(),
                    certificate_chain: certificate.clone(),
                    ..Default::default()
                },
            })
            .collect();
        results
    }

    #[test]
    fn a_representative_chain_that_switched_to_another_served_chain_is_no_drift() {
        // Regression: when one backend was not reached, the representative
        // moved to the other backend's chain and the diff reported a
        // replaced certificate although no address changed.
        let both = multi_ip_scan(
            test_certificate("b"),
            &[
                ("192.0.2.1", Some(test_certificate("a"))),
                ("192.0.2.2", Some(test_certificate("b"))),
            ],
        );
        let one_unreached = multi_ip_scan(
            test_certificate("a"),
            &[
                ("192.0.2.1", Some(test_certificate("a"))),
                ("192.0.2.2", None),
            ],
        );
        let diff = ScanDiff::compare(&both, &one_unreached).unwrap();
        assert!(diff.representative_chain_switched);
        assert!(diff.certificate_changes.is_empty(), "{diff:?}");
        assert!(diff.endpoint_certificate_changes.is_empty(), "{diff:?}");
        assert!(!diff.has_changes(), "{}", diff.to_terminal());

        // A chain that changed while the representative switched to it is
        // still drift, compared with that chain as the earlier scan saw it.
        let mut broken = test_certificate("a");
        broken.validation.valid = false;
        let one_broken = multi_ip_scan(
            broken.clone(),
            &[("192.0.2.1", Some(broken)), ("192.0.2.2", None)],
        );
        let diff = ScanDiff::compare(&both, &one_broken).unwrap();
        assert!(diff.representative_chain_switched);
        let fields: Vec<_> = diff
            .certificate_changes
            .iter()
            .map(|change| change.field.as_str())
            .collect();
        assert_eq!(fields, ["valid"]);
        assert!(
            !diff
                .to_terminal()
                .contains("Certificate fingerprint changed")
        );
    }

    #[test]
    fn a_replaced_certificate_of_another_key_type_is_drift() {
        // Regression: `diff` compared only the main chain and each
        // address's, so a dual-certificate server whose RSA certificate was
        // replaced (or expired) showed no drift, while `--compare` on the
        // stored scans reported it.
        let with_rsa = |rsa: &str| ScanResults {
            target: "example.com:443".to_string(),
            certificate_chain: Some(test_certificate("ecdsa")),
            additional_certificate_chains: vec![crate::scanner::KeyTypeCertificateChain {
                key_type: "RSA".to_string(),
                analysis: test_certificate(rsa),
            }],
            ..Default::default()
        };
        let diff = ScanDiff::compare(&with_rsa("rsa"), &with_rsa("rsa-new")).unwrap();
        assert!(diff.certificate_changes.is_empty());
        let changed: Vec<_> = diff
            .endpoint_certificate_changes
            .iter()
            .map(|change| change.endpoint.as_str())
            .collect();
        assert_eq!(changed, ["RSA"]);
        assert!(
            diff.to_terminal()
                .contains("Certificate fingerprint changed on RSA")
        );
        assert!(
            !ScanDiff::compare(&with_rsa("rsa"), &with_rsa("rsa"))
                .unwrap()
                .has_changes()
        );

        // Each address of a multi-IP scan keeps its own other chains.
        let backends = |rsa: &str| {
            let mut results = multi_ip_scan(
                test_certificate("ecdsa"),
                &[
                    ("192.0.2.1", Some(test_certificate("ecdsa"))),
                    ("192.0.2.2", Some(test_certificate("ecdsa"))),
                ],
            );
            for (index, address) in results.scan_metadata.scanned_ips.iter_mut().enumerate() {
                let fingerprint = if index == 0 { "rsa" } else { rsa };
                address.results.additional_certificate_chains =
                    vec![crate::scanner::KeyTypeCertificateChain {
                        key_type: "RSA".to_string(),
                        analysis: test_certificate(fingerprint),
                    }];
            }
            results
        };
        let diff = ScanDiff::compare(&backends("rsa"), &backends("rsa-new")).unwrap();
        let changed: Vec<_> = diff
            .endpoint_certificate_changes
            .iter()
            .map(|change| change.endpoint.as_str())
            .collect();
        assert_eq!(changed, ["192.0.2.2 RSA"]);
    }

    #[test]
    fn another_key_types_chain_that_was_added_or_removed_is_drift() {
        // Regression: a dual RSA+ECDSA server that stopped serving (or began
        // serving) its RSA chain showed no certificate change.
        let ecdsa_only = ScanResults {
            target: "example.com:443".to_string(),
            certificate_chain: Some(test_certificate("ecdsa")),
            ..Default::default()
        };
        let dual = ScanResults {
            additional_certificate_chains: vec![crate::scanner::KeyTypeCertificateChain {
                key_type: "RSA".to_string(),
                analysis: test_certificate("rsa"),
            }],
            ..ecdsa_only.clone()
        };

        let removed = ScanDiff::compare(&dual, &ecdsa_only).unwrap();
        let [change] = removed.endpoint_certificate_changes.as_slice() else {
            panic!("{removed:?}");
        };
        assert_eq!(change.endpoint, "RSA");
        assert_eq!(change.previous_fingerprint.as_deref(), Some("rsa"));
        assert_eq!(change.current_fingerprint, None);
        assert!(
            removed
                .to_terminal()
                .contains("RSA certificate chain no longer served (was rsa)"),
            "{}",
            removed.to_terminal()
        );

        let added = ScanDiff::compare(&ecdsa_only, &dual).unwrap();
        let [change] = added.endpoint_certificate_changes.as_slice() else {
            panic!("{added:?}");
        };
        assert_eq!(change.previous_fingerprint, None);
        assert_eq!(change.current_fingerprint.as_deref(), Some("rsa"));
        assert!(
            added
                .to_terminal()
                .contains("RSA certificate chain now served: rsa")
        );

        // Regression: a scan whose RSA probe failed (reset, silence) left
        // the RSA chain out, which read as "no longer served".
        let unprobed = ScanResults {
            unprobed_certificate_key_types: vec!["RSA".to_string()],
            ..ecdsa_only.clone()
        };
        for (previous, current) in [(&dual, &unprobed), (&unprobed, &dual)] {
            let diff = ScanDiff::compare(previous, current).unwrap();
            assert!(!diff.has_changes(), "{diff:?}");
        }
        // Per address of a multi-IP scan.
        let backends = |rsa: bool| {
            let mut results = multi_ip_scan(
                test_certificate("ecdsa"),
                &[("192.0.2.1", Some(test_certificate("ecdsa")))],
            );
            let address = &mut results.scan_metadata.scanned_ips[0].results;
            if rsa {
                address.additional_certificate_chains = dual.additional_certificate_chains.clone();
            } else {
                address.unprobed_certificate_key_types = vec!["RSA".to_string()];
            }
            results
        };
        let diff = ScanDiff::compare(&backends(true), &backends(false)).unwrap();
        assert!(diff.endpoint_certificate_changes.is_empty(), "{diff:?}");
    }

    #[test]
    fn a_backend_that_replaced_its_certificate_is_drift() {
        let previous = multi_ip_scan(
            test_certificate("a"),
            &[
                ("192.0.2.1", Some(test_certificate("a"))),
                ("192.0.2.2", Some(test_certificate("a"))),
                ("192.0.2.3", Some(test_certificate("a"))),
            ],
        );
        // The representative chain is the most common one, so a single
        // backend's replacement does not show in it.
        let current = multi_ip_scan(
            test_certificate("a"),
            &[
                ("192.0.2.1", Some(test_certificate("a"))),
                ("192.0.2.2", Some(test_certificate("weak"))),
                ("192.0.2.3", None),
            ],
        );

        let diff = ScanDiff::compare(&previous, &current).unwrap();
        assert!(diff.has_changes());
        assert!(diff.certificate_changes.is_empty());
        assert_eq!(diff.endpoint_certificate_changes.len(), 1);
        let change = &diff.endpoint_certificate_changes[0];
        assert_eq!(change.endpoint, "192.0.2.2");
        assert_eq!(change.previous_fingerprint.as_deref(), Some("a"));
        assert_eq!(change.current_fingerprint.as_deref(), Some("weak"));
        assert_eq!(
            change.changes,
            [CertificateChange {
                field: "chain".to_string(),
                previous: Some("a".to_string()),
                current: Some("weak".to_string()),
            }]
        );
        let rendered = diff.to_terminal();
        assert!(rendered.contains("Scan drift detected"));
        assert!(rendered.contains("Certificate fingerprint changed on 192.0.2.2"));
        assert!(rendered.contains("Certificate chain on 192.0.2.2: a -> weak"));
        let json = serde_json::to_value(&diff).unwrap();
        assert_eq!(
            json["endpoint_certificate_changes"][0]["endpoint"],
            "192.0.2.2"
        );

        // The same scans in the other order: the address that was scanned
        // before but failed now is not compared.
        let reverse = ScanDiff::compare(&current, &previous).unwrap();
        assert_eq!(reverse.endpoint_certificate_changes.len(), 1);
        assert_eq!(
            reverse.endpoint_certificate_changes[0].endpoint,
            "192.0.2.2"
        );

        // The same comparison from `--json` files (`scanned_ips[].results`).
        let directory = tempfile::tempdir().unwrap();
        let read_back = |name: &str, scan: &ScanResults| {
            let path = directory.path().join(name);
            std::fs::write(&path, scan.to_json(false).unwrap()).unwrap();
            crate::commands::ScanDiffCommand::read_scan(&path).unwrap()
        };
        let from_files = ScanDiff::compare(
            &read_back("previous.json", &previous),
            &read_back("current.json", &current),
        )
        .unwrap();
        assert_eq!(
            from_files.endpoint_certificate_changes,
            diff.endpoint_certificate_changes
        );
    }

    #[test]
    fn a_backend_whose_certificate_broke_behind_the_same_leaf_is_drift() {
        let previous = multi_ip_scan(
            test_certificate("a"),
            &[
                ("192.0.2.1", Some(test_certificate("a"))),
                ("192.0.2.2", Some(test_certificate("a"))),
            ],
        );
        let mut untrusted = test_certificate("a");
        untrusted.validation.valid = false;
        untrusted.validation.trust_chain_valid = false;
        let current = multi_ip_scan(
            test_certificate("a"),
            &[
                ("192.0.2.1", Some(test_certificate("a"))),
                ("192.0.2.2", Some(untrusted.clone())),
            ],
        );

        let diff = ScanDiff::compare(&previous, &current).unwrap();
        assert!(diff.has_changes());
        let [change] = diff.endpoint_certificate_changes.as_slice() else {
            panic!("{:?}", diff.endpoint_certificate_changes);
        };
        assert_eq!(change.endpoint, "192.0.2.2");
        assert_eq!(change.previous_fingerprint.as_deref(), Some("a"));
        assert_eq!(change.current_fingerprint.as_deref(), Some("a"));
        let fields: Vec<&str> = change.changes.iter().map(|c| c.field.as_str()).collect();
        assert_eq!(fields, ["trust_chain_valid", "valid"]);
        let rendered = diff.to_terminal();
        assert!(!rendered.contains("Certificate fingerprint changed on"));
        assert!(rendered.contains("Certificate valid on 192.0.2.2: true -> false"));

        // Every backend broke the same way: the representative chain shows
        // it once, not once per address.
        let everywhere = multi_ip_scan(
            untrusted.clone(),
            &[
                ("192.0.2.1", Some(untrusted.clone())),
                ("192.0.2.2", Some(untrusted)),
            ],
        );
        let diff = ScanDiff::compare(&previous, &everywhere).unwrap();
        assert_eq!(diff.certificate_changes.len(), 2);
        assert!(diff.endpoint_certificate_changes.is_empty());
    }

    #[test]
    fn backend_certificates_follow_the_endpoint_rule_of_compare() {
        let previous = multi_ip_scan(
            test_certificate("a"),
            &[
                ("192.0.2.1", Some(test_certificate("a"))),
                ("192.0.2.2", Some(test_certificate("b"))),
            ],
        );
        // A renewal on every address is the representative change only.
        let renewed = multi_ip_scan(
            test_certificate("c"),
            &[
                ("192.0.2.1", Some(test_certificate("c"))),
                ("192.0.2.2", Some(test_certificate("b"))),
            ],
        );
        let diff = ScanDiff::compare(&previous, &renewed).unwrap();
        assert!(diff.endpoint_certificate_changes.is_empty());
        assert!(diff.has_changes());

        // A new address is drift only when it serves a leaf the earlier
        // scan saw nowhere.
        let grown = multi_ip_scan(
            test_certificate("a"),
            &[
                ("192.0.2.1", Some(test_certificate("a"))),
                ("192.0.2.2", Some(test_certificate("b"))),
                ("192.0.2.3", Some(test_certificate("b"))),
                ("192.0.2.4", Some(test_certificate("unknown"))),
                ("192.0.2.5", Some(test_certificate("unknown"))),
                ("192.0.2.6", None),
            ],
        );
        // An address scanned without certificate data, or whose chain has no
        // leaf, has no leaf to compare.
        let mut grown = grown;
        grown.scan_metadata.scanned_ips[4]
            .results
            .certificate_chain
            .as_mut()
            .unwrap()
            .chain
            .certificates
            .clear();
        grown.scan_metadata.scanned_ips[5].error = None;
        let diff = ScanDiff::compare(&previous, &grown).unwrap();
        let [change] = diff.endpoint_certificate_changes.as_slice() else {
            panic!("{:?}", diff.endpoint_certificate_changes);
        };
        assert_eq!(change.endpoint, "192.0.2.4");
        assert_eq!(change.previous_fingerprint, None);
        assert!(change.changes.is_empty());
        assert!(
            diff.to_terminal()
                .contains("Certificate on 192.0.2.4 (not reached by the previous scan): unknown")
        );

        // A single-address baseline holds no other backend's leaf.
        let single = ScanResults {
            target: "example.com:443".to_string(),
            certificate_chain: Some(test_certificate("a")),
            ..Default::default()
        };
        let diff = ScanDiff::compare(&single, &grown).unwrap();
        assert!(diff.endpoint_certificate_changes.is_empty());
        assert!(!diff.has_changes());
    }

    /// One address of a multi-IP scan: its supported protocols (TLS 1.3
    /// unsupported unless listed), its suites as `(protocol, name)` and its
    /// grade.
    fn backend(
        supported: &[Protocol],
        suites: &[(Protocol, &str)],
        grade: Option<(Grade, u8)>,
    ) -> ScanResults {
        let mut ciphers: HashMap<Protocol, ProtocolCipherSummary> = HashMap::new();
        for (protocol, name) in suites {
            ciphers
                .entry(*protocol)
                .or_insert_with(|| cipher_summary(*protocol, &[], 0))
                .supported_ciphers
                .push(test_cipher(name));
        }
        ScanResults {
            target: "example.com:443".to_string(),
            protocols: [Protocol::TLS10, Protocol::TLS12, Protocol::TLS13]
                .into_iter()
                .map(|protocol| test_protocol(protocol, supported.contains(&protocol)))
                .collect(),
            ciphers,
            rating: grade.map(|(grade, score)| test_rating(grade, score)),
            ..Default::default()
        }
    }

    /// A multi-IP scan with the worst-case aggregate `aggregate` and the
    /// addresses `backends`.
    fn multi_ip_backends(
        mut aggregate: ScanResults,
        backends: &[(&str, ScanResults)],
    ) -> ScanResults {
        aggregate.scan_metadata.scanned_ips = backends
            .iter()
            .map(|(ip, results)| crate::utils::anycast::IpScanResult {
                ip: ip.parse().unwrap(),
                error: None,
                results: results.clone(),
            })
            .collect();
        aggregate
    }

    #[test]
    fn a_backend_change_the_aggregate_masks_is_drift() {
        use Protocol::{TLS12, TLS13};
        let strong = backend(
            &[TLS12, TLS13],
            &[(TLS12, "A"), (TLS12, "B")],
            Some((Grade::A, 90)),
        );
        let weak = backend(
            &[TLS12],
            &[(TLS12, "A"), (TLS12, "B")],
            Some((Grade::B, 70)),
        );
        // The aggregate: TLS 1.3 only when every address offers it, the
        // union of suites, the worst grade.
        let aggregate = backend(
            &[TLS12],
            &[(TLS12, "A"), (TLS12, "B")],
            Some((Grade::B, 70)),
        );
        let previous = multi_ip_backends(
            aggregate.clone(),
            &[("192.0.2.1", strong), ("192.0.2.2", weak.clone())],
        );
        // 192.0.2.1 drops TLS 1.3 and suite B and falls to A-; none of it
        // changes the aggregate. A new address is left to the aggregate.
        let degraded = backend(&[TLS12], &[(TLS12, "A")], Some((Grade::AMinus, 85)));
        let mut current = multi_ip_backends(
            aggregate,
            &[
                ("192.0.2.1", degraded),
                ("192.0.2.2", weak.clone()),
                (
                    "192.0.2.3",
                    backend(&[TLS12], &[(TLS12, "C")], Some((Grade::A, 90))),
                ),
            ],
        );

        let diff = ScanDiff::compare(&previous, &current).unwrap();
        assert!(diff.has_changes());
        assert!(diff.protocols.removed.is_empty());
        assert!(diff.ciphers.removed.is_empty());
        assert!(diff.rating_change().is_none());
        let [change] = diff.endpoint_changes.as_slice() else {
            panic!("{:?}", diff.endpoint_changes);
        };
        assert_eq!(change.endpoint, "192.0.2.1");
        assert_eq!(change.protocols.removed, ["TLS13"]);
        assert!(change.protocols.added.is_empty());
        assert_eq!(change.ciphers.removed, ["TLS12:B"]);
        assert_eq!(change.previous_rating.as_ref().unwrap().grade, "A");
        assert_eq!(change.current_rating.as_ref().unwrap().grade, "A-");
        let rendered = diff.to_terminal();
        assert!(rendered.contains("Scan drift detected"), "{rendered}");
        assert!(
            rendered.contains("Protocols removed on 192.0.2.1: TLS13"),
            "{rendered}"
        );
        assert!(
            rendered.contains("Ciphers removed on 192.0.2.1: TLS12:B"),
            "{rendered}"
        );
        assert!(
            rendered.contains("Rating on 192.0.2.1: A (90) -> A- (85)"),
            "{rendered}"
        );
        let json = serde_json::to_value(&diff).unwrap();
        assert_eq!(json["endpoint_changes"][0]["endpoint"], "192.0.2.1");
        assert_eq!(
            json["endpoint_changes"][0]["protocols"]["removed"][0],
            "TLS13"
        );

        // The reverse: the address regains what it lost.
        let reverse = ScanDiff::compare(&current, &previous).unwrap();
        assert_eq!(reverse.endpoint_changes[0].protocols.added, ["TLS13"]);
        assert!(
            reverse
                .to_terminal()
                .contains("Protocols added on 192.0.2.1: TLS13")
        );
        assert!(
            reverse
                .to_terminal()
                .contains("Ciphers added on 192.0.2.1: TLS12:B")
        );

        // The same comparison from `--json` files.
        let directory = tempfile::tempdir().unwrap();
        let read_back = |name: &str, scan: &ScanResults| {
            let path = directory.path().join(name);
            std::fs::write(&path, scan.to_json(false).unwrap()).unwrap();
            crate::commands::ScanDiffCommand::read_scan(&path).unwrap()
        };
        let from_files = ScanDiff::compare(
            &read_back("previous.json", &previous),
            &read_back("current.json", &current),
        )
        .unwrap();
        assert_eq!(from_files.endpoint_changes, diff.endpoint_changes);

        // An address the current scan could not reach is not compared.
        current.scan_metadata.scanned_ips[0].error = Some("timed out".to_string());
        assert!(
            !ScanDiff::compare(&previous, &current)
                .unwrap()
                .has_changes()
        );

        // A single-address baseline holds no other backend's results.
        let single = backend(
            &[TLS12],
            &[(TLS12, "A"), (TLS12, "B")],
            Some((Grade::B, 70)),
        );
        assert!(
            ScanDiff::compare(&single, &current)
                .unwrap()
                .endpoint_changes
                .is_empty()
        );
    }

    #[test]
    fn a_change_on_every_backend_is_reported_once() {
        use Protocol::{TLS10, TLS12};
        let legacy = backend(
            &[TLS10, TLS12],
            &[(TLS10, "A"), (TLS12, "A")],
            Some((Grade::B, 70)),
        );
        let modern = backend(&[TLS12], &[(TLS12, "A")], Some((Grade::A, 90)));
        let previous = multi_ip_backends(
            legacy.clone(),
            &[("192.0.2.1", legacy.clone()), ("192.0.2.2", legacy)],
        );
        let current = multi_ip_backends(
            modern.clone(),
            &[("192.0.2.1", modern.clone()), ("192.0.2.2", modern)],
        );
        let diff = ScanDiff::compare(&previous, &current).unwrap();
        assert_eq!(diff.protocols.removed, ["TLS10"]);
        assert_eq!(diff.ciphers.removed, ["TLS10:A"]);
        assert!(diff.rating_change().is_some());
        assert!(
            diff.endpoint_changes.is_empty(),
            "{:?}",
            diff.endpoint_changes
        );

        // Re-enabling TLS 1.0 everywhere is reported once as well.
        let reverse = ScanDiff::compare(&current, &previous).unwrap();
        assert_eq!(reverse.protocols.added, ["TLS10"]);
        assert_eq!(reverse.ciphers.added, ["TLS10:A"]);
        assert!(
            reverse.endpoint_changes.is_empty(),
            "{:?}",
            reverse.endpoint_changes
        );
    }

    #[test]
    fn a_backend_change_with_an_unchanged_grade_reports_no_rating() {
        use Protocol::{TLS12, TLS13};
        let full = backend(&[TLS12, TLS13], &[(TLS12, "A")], Some((Grade::A, 90)));
        let tls12_only = backend(&[TLS12], &[(TLS12, "A")], Some((Grade::A, 90)));
        let previous = multi_ip_backends(
            tls12_only.clone(),
            &[("192.0.2.1", full), ("192.0.2.2", tls12_only.clone())],
        );
        let current = multi_ip_backends(
            tls12_only.clone(),
            &[("192.0.2.1", tls12_only.clone()), ("192.0.2.2", tls12_only)],
        );
        let diff = ScanDiff::compare(&previous, &current).unwrap();
        let [change] = diff.endpoint_changes.as_slice() else {
            panic!("{:?}", diff.endpoint_changes);
        };
        assert_eq!(change.protocols.removed, ["TLS13"]);
        assert!(change.previous_rating.is_none() && change.current_rating.is_none());
        let rendered = diff.to_terminal();
        assert!(
            rendered.contains("Protocols removed on 192.0.2.1: TLS13"),
            "{rendered}"
        );
        assert!(!rendered.contains("Rating on 192.0.2.1"), "{rendered}");
    }

    #[test]
    fn backend_sections_one_scan_could_not_establish_are_not_compared() {
        use Protocol::{TLS12, TLS13};
        let full = backend(&[TLS12, TLS13], &[(TLS12, "A")], Some((Grade::A, 90)));
        let mut inconclusive = full.clone();
        inconclusive.protocols[2].supported = false;
        inconclusive.protocols[2].inconclusive = true;
        let mut protocols_only = full.clone();
        protocols_only.ciphers.clear();
        protocols_only.rating = None;
        let previous = multi_ip_backends(
            full.clone(),
            &[("192.0.2.1", full.clone()), ("192.0.2.2", full.clone())],
        );
        let current = multi_ip_backends(
            full.clone(),
            &[("192.0.2.1", inconclusive), ("192.0.2.2", protocols_only)],
        );
        let diff = ScanDiff::compare(&previous, &current).unwrap();
        assert!(!diff.has_changes(), "{diff:?}");
        assert_eq!(
            diff.not_compared,
            [
                "protocols.TLS13 on 192.0.2.1",
                "ciphers.TLS13 on 192.0.2.1",
                "ciphers on 192.0.2.2",
            ]
        );

        // Sections the aggregate did not compare are not compared per
        // address either.
        let mut unmeasured = current.clone();
        unmeasured.ciphers.clear();
        let diff = ScanDiff::compare(&previous, &unmeasured).unwrap();
        assert_eq!(
            diff.not_compared,
            ["ciphers", "protocols.TLS13 on 192.0.2.1",]
        );
    }
}
