// ChangeTracker cipher-change detection and classification

use super::*;
use crate::db::analytics::cipher_strength::cipher_strength_category;

impl ChangeTracker {
    pub(super) async fn detect_cipher_changes(
        &self,
        scan_id_1: i64,
        scan_id_2: i64,
        timestamp: DateTime<Utc>,
    ) -> crate::Result<Vec<ChangeEvent>> {
        let ciphers1 = self.get_ciphers(scan_id_1).await?;
        let ciphers2 = self.get_ciphers(scan_id_2).await?;
        // A scan without cipher enumeration (for example `-p`) stores no cipher
        // rows; it is not evidence that every cipher was added or removed.
        if ciphers1.is_empty() || ciphers2.is_empty() {
            #[rustfmt::skip]
            tracing::debug!(event_name = "database.change_tracker.ciphers_not_compared", outcome = "cipher_data_missing", "A scan has no cipher data; cipher changes not detected");
            return Ok(Vec::new());
        }

        let mut changes = Vec::new();
        // A cipher list left incomplete by failed probes, or of an
        // inconclusive protocol, may miss suites the server still accepts.
        let uncertain = uncertain_protocols(
            &self.get_protocols(scan_id_1).await?,
            &self.get_protocols(scan_id_2).await?,
        )
        .cipher_lists;
        let comparable = |ciphers: &[CipherRecord]| {
            ciphers
                .iter()
                .filter(|cipher| !uncertain.contains(&protocol_identity(&cipher.protocol_name)))
                .map(|cipher| (Self::cipher_identity(cipher), cipher.clone()))
                .collect::<BTreeMap<(String, String), CipherRecord>>()
        };
        let set1 = comparable(&ciphers1);
        let set2 = comparable(&ciphers2);

        for (key, old) in &set1 {
            if let Some(new) = set2.get(key) {
                if old.same_attributes(new) {
                    continue;
                }

                changes.push(ChangeEvent {
                    change_type: ChangeType::Cipher,
                    severity: Self::cipher_change_severity(old, new),
                    description: format!(
                        "Cipher changed: {} [{}]",
                        old.cipher_name.as_str(),
                        old.protocol_name.as_str()
                    ),
                    previous_value: Some(Self::cipher_detail(old)),
                    current_value: Some(Self::cipher_detail(new)),
                    timestamp,
                });
            } else {
                changes.push(ChangeEvent {
                    change_type: ChangeType::Cipher,
                    severity: Self::cipher_removed_severity(&old.strength),
                    description: format!(
                        "Cipher removed: {} [{}]",
                        old.cipher_name.as_str(),
                        old.protocol_name.as_str()
                    ),
                    previous_value: Some(Self::cipher_detail(old)),
                    current_value: None,
                    timestamp,
                });
            }
        }

        for (key, new) in &set2 {
            if set1.contains_key(key) {
                continue;
            }

            changes.push(ChangeEvent {
                change_type: ChangeType::Cipher,
                severity: Self::cipher_added_severity(&new.strength),
                description: format!(
                    "Cipher added: {} [{}]",
                    new.cipher_name.as_str(),
                    new.protocol_name.as_str()
                ),
                previous_value: None,
                current_value: Some(Self::cipher_detail(new)),
                timestamp,
            });
        }

        Ok(changes)
    }

    /// A weak suite gone is Low, any other Info.
    pub(super) fn cipher_removed_severity(strength: &str) -> ChangeSeverity {
        if Self::is_weak_cipher_strength(strength) {
            ChangeSeverity::Low
        } else {
            ChangeSeverity::Info
        }
    }

    /// A weak suite accepted is High, a medium one Medium, a strong one Info.
    pub(super) fn cipher_added_severity(strength: &str) -> ChangeSeverity {
        match Self::cipher_strength_rank(strength) {
            0 => ChangeSeverity::High,
            1 => ChangeSeverity::Medium,
            _ => ChangeSeverity::Info,
        }
    }

    fn cipher_identity(cipher: &CipherRecord) -> (String, String) {
        (
            protocol_identity(&cipher.protocol_name),
            cipher.cipher_name.clone(),
        )
    }

    fn is_weak_cipher_strength(strength: &str) -> bool {
        cipher_strength_category(strength) == "weak"
    }

    fn cipher_strength_rank(strength: &str) -> i32 {
        match cipher_strength_category(strength) {
            "weak" => 0,
            "medium" => 1,
            "strong" => 2,
            _ => 1,
        }
    }

    fn cipher_change_severity(old: &CipherRecord, new: &CipherRecord) -> ChangeSeverity {
        let mut severity = ChangeSeverity::Info;

        if old.strength != new.strength {
            let strength_severity = match (
                Self::cipher_strength_rank(&old.strength),
                Self::cipher_strength_rank(&new.strength),
            ) {
                (old_rank, new_rank) if new_rank < old_rank => ChangeSeverity::High,
                (old_rank, new_rank) if new_rank > old_rank => ChangeSeverity::Low,
                _ => ChangeSeverity::Medium,
            };
            severity = severity.max(strength_severity);
        }

        if old.bits != new.bits {
            let bit_severity = match (old.bits, new.bits) {
                (Some(old_bits), Some(new_bits)) if new_bits < old_bits => ChangeSeverity::High,
                (Some(old_bits), Some(new_bits)) if new_bits > old_bits => ChangeSeverity::Low,
                _ => ChangeSeverity::Medium,
            };
            severity = severity.max(bit_severity);
        }

        if old.forward_secrecy != new.forward_secrecy {
            let fs_severity = if old.forward_secrecy && !new.forward_secrecy {
                ChangeSeverity::High
            } else {
                ChangeSeverity::Low
            };
            severity = severity.max(fs_severity);
        }

        if old.key_exchange != new.key_exchange
            || old.authentication != new.authentication
            || old.encryption != new.encryption
            || old.mac != new.mac
        {
            severity = severity.max(ChangeSeverity::Medium);
        }

        severity
    }

    pub(super) fn cipher_detail(cipher: &CipherRecord) -> String {
        format!(
            "protocol={}, cipher={}, key_exchange={}, authentication={}, encryption={}, mac={}, bits={}, forward_secrecy={}, strength={}",
            cipher.protocol_name.as_str(),
            cipher.cipher_name.as_str(),
            cipher.key_exchange.as_deref().unwrap_or("N/A"),
            cipher.authentication.as_deref().unwrap_or("N/A"),
            cipher.encryption.as_deref().unwrap_or("N/A"),
            cipher.mac.as_deref().unwrap_or("N/A"),
            cipher
                .bits
                .map(|bits| bits.to_string())
                .unwrap_or_else(|| "N/A".to_string()),
            cipher.forward_secrecy,
            cipher.strength
        )
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn cipher(strength: &str, forward_secrecy: bool) -> CipherRecord {
        CipherRecord::new(
            1,
            "TLS 1.2".to_string(),
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string(),
            strength.to_string(),
            forward_secrecy,
        )
    }

    #[test]
    fn cipher_change_severity_covers_strength_bits_security_and_metadata() {
        assert_eq!(ChangeTracker::cipher_strength_rank("unknown"), 1);
        assert!(ChangeTracker::is_weak_cipher_strength("export"));

        assert_eq!(
            ChangeTracker::cipher_change_severity(&cipher("weak", false), &cipher("strong", false)),
            ChangeSeverity::Low
        );
        assert_eq!(
            ChangeTracker::cipher_change_severity(&cipher("strong", false), &cipher("weak", false)),
            ChangeSeverity::High
        );
        assert_eq!(
            ChangeTracker::cipher_change_severity(
                &cipher("medium", false),
                &cipher("unknown", false)
            ),
            ChangeSeverity::Medium
        );
        assert_eq!(
            ChangeTracker::cipher_change_severity(
                &cipher("strong", true).with_details(
                    "ECDHE".into(),
                    "RSA".into(),
                    "AES".into(),
                    "SHA".into(),
                    256
                ),
                &cipher("strong", false).with_details(
                    "ECDHE".into(),
                    "RSA".into(),
                    "AES".into(),
                    "SHA".into(),
                    128
                ),
            ),
            ChangeSeverity::High
        );
        assert_eq!(
            ChangeTracker::cipher_change_severity(
                &cipher("strong", false).with_details(
                    "ECDHE".into(),
                    "RSA".into(),
                    "AES".into(),
                    "SHA".into(),
                    128
                ),
                &cipher("strong", false).with_details(
                    "ECDHE".into(),
                    "RSA".into(),
                    "AES".into(),
                    "SHA".into(),
                    256
                ),
            ),
            ChangeSeverity::Low
        );
        assert_eq!(
            ChangeTracker::cipher_change_severity(
                &cipher("strong", false),
                &cipher("strong", false).with_details(
                    "ECDHE".into(),
                    "RSA".into(),
                    "AES".into(),
                    "SHA".into(),
                    256
                ),
            ),
            ChangeSeverity::Medium
        );
        assert_eq!(
            ChangeTracker::cipher_change_severity(
                &cipher("strong", false),
                &cipher("strong", true)
            ),
            ChangeSeverity::Low
        );
        assert_eq!(
            ChangeTracker::cipher_change_severity(
                &cipher("strong", false).with_details(
                    "ECDHE".into(),
                    "RSA".into(),
                    "AES".into(),
                    "SHA".into(),
                    256
                ),
                &cipher("strong", false).with_details(
                    "DHE".into(),
                    "RSA".into(),
                    "AES".into(),
                    "SHA".into(),
                    256
                ),
            ),
            ChangeSeverity::Medium
        );
        assert_eq!(
            ChangeTracker::cipher_change_severity(
                &cipher("strong", false),
                &cipher("strong", false)
            ),
            ChangeSeverity::Info
        );
    }

    #[test]
    fn cipher_detail_formats_optional_fields_and_identity_normalizes_protocols() {
        let empty = cipher("strong", true);
        assert!(ChangeTracker::cipher_detail(&empty).contains("key_exchange=N/A"));

        let detailed = empty.with_details(
            "ECDHE".into(),
            "RSA".into(),
            "AES-128-GCM".into(),
            "SHA256".into(),
            128,
        );
        let detail = ChangeTracker::cipher_detail(&detailed);
        assert!(detail.contains("key_exchange=ECDHE"));
        assert!(detail.contains("encryption=AES-128-GCM"));
        assert!(detail.contains("bits=128"));
        assert_eq!(
            ChangeTracker::cipher_identity(&CipherRecord {
                protocol_name: "TLSv1.2".into(),
                ..detailed.clone()
            }),
            ChangeTracker::cipher_identity(&detailed)
        );
    }
}
