// ChangeTracker certificate-change detection

use super::*;
use crate::db::analytics::leaf_certificates::{
    EndpointLeafChange, changed_endpoint_leaves, representative_leaf_switched,
    scan_leaf_certificates,
};

impl ChangeTracker {
    pub(super) async fn detect_certificate_changes(
        &self,
        scan_id_1: i64,
        scan_id_2: i64,
        timestamp: DateTime<Utc>,
    ) -> crate::Result<Vec<ChangeEvent>> {
        let leaves1 = scan_leaf_certificates(&self.db, scan_id_1).await?;
        let leaves2 = scan_leaf_certificates(&self.db, scan_id_2).await?;
        let mut changes = Vec::new();
        for change in changed_endpoint_leaves(&leaves1, &leaves2) {
            changes.extend(endpoint_certificate_changes(&change, timestamp));
        }
        // A representative that moved to another chain the target already
        // served changed no certificate; the endpoints carry any change.
        let mut representative = if representative_leaf_switched(&leaves1, &leaves2) {
            Vec::new()
        } else {
            detect_certificate_changes_between(
                leaves1.representative,
                leaves2.representative,
                timestamp,
            )
        };
        representative.append(&mut changes);
        Ok(representative)
    }
}

/// The changes of one endpoint's leaf, each naming the endpoint. An endpoint
/// the older scan did not reach is one change: it serves a leaf the older
/// scan did not see anywhere; so is a chain served for another key type that
/// was added or is no longer served.
fn endpoint_certificate_changes(
    change: &EndpointLeafChange<'_>,
    timestamp: DateTime<Utc>,
) -> Vec<ChangeEvent> {
    let key_type_chain =
        crate::certificates::endpoint_leaves::key_type_chain_base(change.endpoint).is_some();
    let (previous, current) = match (change.previous, change.current) {
        (Some(previous), Some(current)) => (previous, current),
        (previous, current) => {
            let description = match (current, key_type_chain) {
                (Some(_), true) => format!("{} certificate chain now served", change.endpoint),
                (Some(_), false) => format!(
                    "New endpoint {} serves another certificate",
                    change.endpoint
                ),
                (None, _) => format!("{} certificate chain no longer served", change.endpoint),
            };
            return vec![ChangeEvent {
                change_type: ChangeType::Certificate,
                severity: ChangeSeverity::Medium,
                description,
                previous_value: previous.map(|leaf| leaf.subject.clone()),
                current_value: current.map(|leaf| leaf.subject.clone()),
                timestamp,
            }];
        }
    };
    detect_certificate_changes_between(Some(previous.clone()), Some(current.clone()), timestamp)
        .into_iter()
        .map(|event| ChangeEvent {
            description: format!("{} on {}", event.description, change.endpoint),
            ..event
        })
        .collect()
}

/// A leaf that went from Good to Revoked (Critical: a revoked certificate
/// grades F) or back. Pairs where either scan settled no status are skipped.
pub(super) fn detect_revocation_change(
    scan1: &ScanRecord,
    scan2: &ScanRecord,
    timestamp: DateTime<Utc>,
) -> crate::Result<Option<ChangeEvent>> {
    use crate::certificates::revocation::RevocationStatus;
    use crate::db::analytics::revocation_change::{
        settled_revocation_change, stored_revocation_status,
    };

    let change = settled_revocation_change(
        stored_revocation_status(scan1)?,
        stored_revocation_status(scan2)?,
    );
    Ok(change.map(|(old, new)| {
        let (severity, description) = if new == RevocationStatus::Revoked {
            (ChangeSeverity::Critical, "Certificate revoked")
        } else {
            (ChangeSeverity::Info, "Certificate no longer revoked")
        };
        ChangeEvent {
            change_type: ChangeType::Certificate,
            severity,
            description: description.to_string(),
            previous_value: Some(format!("{old:?}")),
            current_value: Some(format!("{new:?}")),
            timestamp,
        }
    }))
}

/// A stored leaf key's security strength as RSA-equivalent bits (NIST
/// SP 800-57 Part 1 Table 2), to compare keys of different types; `None`
/// when its size or type is unknown.
fn key_strength(cert: &crate::db::CertificateRecord) -> Option<usize> {
    let bits = usize::try_from(cert.public_key_size?).ok()?;
    crate::certificates::parser::PublicKeyFamily::of(cert.public_key_algorithm.as_deref()?)
        .rsa_equivalent_bits(bits)
}

fn detect_certificate_changes_between(
    cert1: Option<crate::db::CertificateRecord>,
    cert2: Option<crate::db::CertificateRecord>,
    timestamp: DateTime<Utc>,
) -> Vec<ChangeEvent> {
    let mut changes = Vec::new();

    match (cert1, cert2) {
        (Some(c1), Some(c2)) => {
            // Different certificate (renewal or replacement)
            if c1.fingerprint_sha256 != c2.fingerprint_sha256 {
                changes.push(ChangeEvent {
                    change_type: ChangeType::Certificate,
                    severity: ChangeSeverity::Medium,
                    description: "Certificate renewed or replaced".to_string(),
                    previous_value: Some(c1.subject.clone()),
                    current_value: Some(c2.subject.clone()),
                    timestamp,
                });

                // Check issuer change
                if c1.issuer != c2.issuer {
                    changes.push(ChangeEvent {
                        change_type: ChangeType::Certificate,
                        severity: ChangeSeverity::High,
                        description: "Certificate issuer changed".to_string(),
                        previous_value: Some(c1.issuer.clone()),
                        current_value: Some(c2.issuer.clone()),
                        timestamp,
                    });
                }

                // Check key size change. Keys of different types compare by
                // strength, not by size: RSA 2048 to ECDSA P-384 is stronger.
                if c1.public_key_size != c2.public_key_size {
                    let (old, new) = if c1.public_key_algorithm == c2.public_key_algorithm {
                        let size = |cert: &crate::db::CertificateRecord| {
                            cert.public_key_size
                                .and_then(|bits| usize::try_from(bits).ok())
                        };
                        (size(&c1), size(&c2))
                    } else {
                        (key_strength(&c1), key_strength(&c2))
                    };
                    let severity = match (old, new) {
                        (Some(old), Some(new)) if new < old => ChangeSeverity::High,
                        (Some(old), Some(new)) if new > old => ChangeSeverity::Low,
                        _ => ChangeSeverity::Medium,
                    };

                    changes.push(ChangeEvent {
                        change_type: ChangeType::Certificate,
                        severity,
                        description: "Certificate key size changed".to_string(),
                        previous_value: c1.public_key_size.map(|s| format!("{} bits", s)),
                        current_value: c2.public_key_size.map(|s| format!("{} bits", s)),
                        timestamp,
                    });
                }

                // Check expiration extension
                if c2.not_after > c1.not_after {
                    changes.push(ChangeEvent {
                        change_type: ChangeType::Certificate,
                        severity: ChangeSeverity::Info,
                        description: "Certificate validity extended".to_string(),
                        previous_value: Some(c1.not_after.format("%Y-%m-%d").to_string()),
                        current_value: Some(c2.not_after.format("%Y-%m-%d").to_string()),
                        timestamp,
                    });
                } else if c2.not_after < c1.not_after {
                    changes.push(ChangeEvent {
                        change_type: ChangeType::Certificate,
                        severity: ChangeSeverity::High,
                        description: "Certificate validity shortened".to_string(),
                        previous_value: Some(c1.not_after.format("%Y-%m-%d").to_string()),
                        current_value: Some(c2.not_after.format("%Y-%m-%d").to_string()),
                        timestamp,
                    });
                }
            }
        }
        // A scan without a stored leaf did not retrieve the certificate
        // (protocol-only scan, or retrieval failed): that is not evidence the
        // server added or removed one.
        (None, Some(_)) | (Some(_), None) => {
            #[rustfmt::skip]
            tracing::debug!(event_name = "database.change_tracker.certificates_not_compared", outcome = "certificate_data_missing", "A scan has no certificate data; certificate changes not detected");
        }
        (None, None) => {}
    }

    changes
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::CertificateRecord;
    use chrono::TimeZone;

    fn certificate(fingerprint: &str) -> CertificateRecord {
        let start = Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap();
        let end = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        CertificateRecord::new(
            fingerprint.to_string(),
            "CN=example.com".to_string(),
            "CN=Example CA".to_string(),
            start,
            end,
            false,
        )
    }

    #[test]
    fn certificate_presence_and_unchanged_fingerprint_are_classified() {
        let timestamp = Utc.with_ymd_and_hms(2026, 1, 2, 0, 0, 0).unwrap();

        assert!(detect_certificate_changes_between(None, None, timestamp).is_empty());

        // One scan without certificate data compares nothing.
        assert!(
            detect_certificate_changes_between(None, Some(certificate("new")), timestamp)
                .is_empty()
        );
        assert!(
            detect_certificate_changes_between(Some(certificate("old")), None, timestamp)
                .is_empty()
        );

        let unchanged = detect_certificate_changes_between(
            Some(certificate("same")),
            Some(certificate("same")),
            timestamp,
        );
        assert!(unchanged.is_empty());

        let same_properties = detect_certificate_changes_between(
            Some(certificate("old")),
            Some(certificate("new")),
            timestamp,
        );
        assert_eq!(same_properties.len(), 1);
        assert_eq!(
            same_properties[0].description,
            "Certificate renewed or replaced"
        );
    }

    #[test]
    fn certificate_replacement_reports_issuer_key_and_validity_changes() {
        let timestamp = Utc.with_ymd_and_hms(2026, 1, 2, 0, 0, 0).unwrap();
        let mut old = certificate("old");
        old.public_key_size = Some(4096);
        let mut new = certificate("new");
        new.subject = "CN=renewed.example.com".to_string();
        new.issuer = "CN=New CA".to_string();
        new.public_key_size = Some(2048);
        new.not_after = Utc.with_ymd_and_hms(2025, 12, 1, 0, 0, 0).unwrap();

        let changes = detect_certificate_changes_between(Some(old), Some(new), timestamp);
        assert_eq!(changes.len(), 4);
        assert_eq!(changes[0].description, "Certificate renewed or replaced");
        assert_eq!(changes[0].previous_value.as_deref(), Some("CN=example.com"));
        assert_eq!(
            changes[0].current_value.as_deref(),
            Some("CN=renewed.example.com")
        );
        assert_eq!(changes[1].description, "Certificate issuer changed");
        assert_eq!(changes[1].severity, ChangeSeverity::High);
        assert_eq!(changes[2].description, "Certificate key size changed");
        assert_eq!(changes[2].severity, ChangeSeverity::High);
        assert_eq!(changes[3].description, "Certificate validity shortened");
        assert_eq!(changes[3].severity, ChangeSeverity::High);
        assert!(changes.iter().all(|change| change.timestamp == timestamp));
    }

    #[test]
    fn certificate_key_size_and_validity_improvements_are_reported() {
        let timestamp = Utc.with_ymd_and_hms(2026, 1, 2, 0, 0, 0).unwrap();
        let mut old = certificate("old");
        old.public_key_size = Some(2048);
        let mut new = certificate("new");
        new.public_key_size = Some(4096);
        new.not_after = Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap();

        let changes = detect_certificate_changes_between(Some(old), Some(new), timestamp);
        assert_eq!(changes.len(), 3);
        assert_eq!(changes[1].description, "Certificate key size changed");
        assert_eq!(changes[1].severity, ChangeSeverity::Low);
        assert_eq!(changes[2].description, "Certificate validity extended");
        assert_eq!(changes[2].severity, ChangeSeverity::Info);
    }

    #[test]
    fn certificate_key_type_change_is_judged_by_strength_not_size() {
        // RSA 2048 replaced by ECDSA P-384 (7680-bit RSA equivalent, NIST
        // SP 800-57 Part 1 Table 2) is a stronger key, not a smaller one;
        // ECDSA P-256 replaced by RSA 2048 is weaker although it has more
        // bits. A key type without a size threshold cannot be ranked.
        let timestamp = Utc.with_ymd_and_hms(2026, 1, 2, 0, 0, 0).unwrap();
        let key = |fingerprint: &str, algorithm: &str, bits: i32| {
            let mut cert = certificate(fingerprint);
            cert.public_key_algorithm = Some(algorithm.to_string());
            cert.public_key_size = Some(bits);
            cert
        };
        let severity = |old: CertificateRecord, new: CertificateRecord| {
            detect_certificate_changes_between(Some(old), Some(new), timestamp)
                .into_iter()
                .find(|change| change.description == "Certificate key size changed")
                .map(|change| change.severity)
        };

        assert_eq!(
            severity(
                key("rsa", "rsaEncryption", 2048),
                key("ec", "id-ecPublicKey", 384)
            ),
            Some(ChangeSeverity::Low)
        );
        assert_eq!(
            severity(
                key("ec", "id-ecPublicKey", 256),
                key("rsa", "rsaEncryption", 2048)
            ),
            Some(ChangeSeverity::High)
        );
        assert_eq!(
            severity(
                key("rsa", "rsaEncryption", 2048),
                key("gost", "1.2.643.7.1.1.1.1", 256)
            ),
            Some(ChangeSeverity::Medium)
        );
        let mut untyped = certificate("untyped");
        untyped.public_key_size = Some(256);
        assert_eq!(
            severity(key("rsa", "rsaEncryption", 2048), untyped),
            Some(ChangeSeverity::Medium)
        );
    }

    #[test]
    fn certificate_key_size_unknown_transition_uses_medium_severity() {
        let timestamp = Utc.with_ymd_and_hms(2026, 1, 2, 0, 0, 0).unwrap();
        let old = certificate("old");
        let mut new = certificate("new");
        new.public_key_size = Some(2048);

        let changes = detect_certificate_changes_between(Some(old), Some(new), timestamp);
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[1].description, "Certificate key size changed");
        assert_eq!(changes[1].severity, ChangeSeverity::Medium);
        assert_eq!(changes[1].previous_value, None);
        assert_eq!(changes[1].current_value.as_deref(), Some("2048 bits"));
    }
}
