// ChangeTracker protocol-change detection

use super::*;

impl ChangeTracker {
    /// An SSL protocol enabled is High, TLS 1.3 Info, other protocols Low.
    pub(super) fn protocol_added_severity(protocol: &str) -> ChangeSeverity {
        if is_ssl_protocol(protocol) {
            ChangeSeverity::High
        } else if is_tls_version(protocol, "1.3") {
            ChangeSeverity::Info
        } else {
            ChangeSeverity::Low
        }
    }

    pub(super) async fn detect_protocol_changes(
        &self,
        scan_id_1: i64,
        scan_id_2: i64,
        timestamp: DateTime<Utc>,
    ) -> crate::Result<Vec<ChangeEvent>> {
        let protocols1 = self.get_protocols(scan_id_1).await?;
        let protocols2 = self.get_protocols(scan_id_2).await?;
        // A scan that did not test protocols stores no protocol rows; it is
        // not evidence that every protocol was disabled or enabled.
        if protocols1.is_empty() || protocols2.is_empty() {
            #[rustfmt::skip]
            tracing::debug!(event_name = "database.change_tracker.protocols_not_compared", outcome = "protocol_data_missing", "A scan has no protocol data; protocol changes not detected");
            return Ok(Vec::new());
        }

        let mut changes = Vec::new();
        // A protocol test that ended inconclusive in either scan says nothing
        // about whether the server supports it.
        let uncertain = uncertain_protocols(&protocols1, &protocols2).protocols;
        let established = |protocols: &[ProtocolRecord]| -> BTreeMap<String, String> {
            protocols
                .iter()
                .filter(|p| p.enabled)
                .map(|p| (protocol_identity(&p.protocol_name), p.protocol_name.clone()))
                .filter(|(identity, _)| !uncertain.contains(identity))
                .collect()
        };

        let protocol_names1 = established(&protocols1);
        let protocol_names2 = established(&protocols2);

        let set1: HashSet<String> = protocol_names1.keys().cloned().collect();
        let set2: HashSet<String> = protocol_names2.keys().cloned().collect();
        let diffs = detect_set_differences(&set1, &set2);

        for proto_key in &diffs.removed {
            let proto = protocol_names1
                .get(proto_key)
                .map(String::as_str)
                .unwrap_or(proto_key.as_str());
            changes.push(ChangeEvent {
                change_type: ChangeType::Protocol,
                severity: ChangeSeverity::Medium,
                description: format!("Protocol removed: {}", proto),
                previous_value: Some("enabled".to_string()),
                current_value: Some("disabled".to_string()),
                timestamp,
            });
        }

        for proto_key in &diffs.added {
            let proto = protocol_names2
                .get(proto_key)
                .map(String::as_str)
                .unwrap_or(proto_key.as_str());
            changes.push(ChangeEvent {
                change_type: ChangeType::Protocol,
                severity: Self::protocol_added_severity(proto),
                description: format!("Protocol added: {}", proto),
                previous_value: Some("disabled".to_string()),
                current_value: Some("enabled".to_string()),
                timestamp,
            });
        }

        // Preferred protocol changes
        let pref1 = protocols1
            .iter()
            .find(|p| p.preferred)
            .map(|p| p.protocol_name.as_str());
        let pref2 = protocols2
            .iter()
            .find(|p| p.preferred)
            .map(|p| p.protocol_name.as_str());

        let pref1_normalized = pref1.map(protocol_identity);
        let pref2_normalized = pref2.map(protocol_identity);

        // Another protocol takes the preferred place while the preferred one
        // is inconclusive; that is not a preference change.
        let preferred_uncertain = [&pref1_normalized, &pref2_normalized]
            .into_iter()
            .flatten()
            .any(|identity| uncertain.contains(identity));
        if pref1_normalized != pref2_normalized && !preferred_uncertain {
            changes.push(ChangeEvent {
                change_type: ChangeType::Protocol,
                severity: ChangeSeverity::Low,
                description: "Preferred protocol changed".to_string(),
                previous_value: pref1.map(str::to_string),
                current_value: pref2.map(str::to_string),
                timestamp,
            });
        }

        Ok(changes)
    }
}
