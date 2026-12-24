// ChangeTracker per-address protocol, cipher and grade changes

use super::*;
use crate::db::analytics::endpoint_changes::{StoredScanRows, cipher_label};
use crate::scanner::diff::EndpointChange;

impl ChangeTracker {
    /// Changes on an address of a multi-IP target that the worst-case
    /// aggregate does not show (see `crate::db::analytics::endpoint_changes`),
    /// graded as the same change of the aggregate is.
    pub(super) async fn detect_endpoint_changes(
        &self,
        (scan_id_1, scan1): (i64, &ScanRecord),
        (scan_id_2, scan2): (i64, &ScanRecord),
        timestamp: DateTime<Utc>,
    ) -> crate::Result<Vec<ChangeEvent>> {
        let stored = self
            .db
            .stored_endpoint_changes(scan1, scan2, scan_id_1, scan_id_2)
            .await?;
        let mut events = Vec::new();
        for change in &stored.changes {
            Self::push_endpoint_events(
                &mut events,
                change,
                &stored.previous,
                &stored.current,
                timestamp,
            );
        }
        Ok(events)
    }

    fn push_endpoint_events(
        events: &mut Vec<ChangeEvent>,
        change: &EndpointChange,
        previous: &StoredScanRows,
        current: &StoredScanRows,
        timestamp: DateTime<Utc>,
    ) {
        let endpoint = change.endpoint.as_str();
        let event =
            |change_type, severity, description, previous_value, current_value| ChangeEvent {
                change_type,
                severity,
                description,
                previous_value,
                current_value,
                timestamp,
            };
        for protocol in &change.protocols.removed {
            events.push(event(
                ChangeType::Protocol,
                ChangeSeverity::Medium,
                format!("Protocol removed on {endpoint}: {protocol}"),
                Some("enabled".to_string()),
                Some("disabled".to_string()),
            ));
        }
        for protocol in &change.protocols.added {
            events.push(event(
                ChangeType::Protocol,
                Self::protocol_added_severity(protocol),
                format!("Protocol added on {endpoint}: {protocol}"),
                Some("disabled".to_string()),
                Some("enabled".to_string()),
            ));
        }
        let suites = |rows: &'_ StoredScanRows, labels: &'_ [String]| -> Vec<CipherRecord> {
            rows.ciphers
                .iter()
                .filter(|cipher| {
                    cipher.endpoint.as_deref() == Some(endpoint)
                        && labels.contains(&cipher_label(cipher))
                })
                .cloned()
                .collect()
        };
        for cipher in suites(previous, &change.ciphers.removed) {
            events.push(event(
                ChangeType::Cipher,
                Self::cipher_removed_severity(&cipher.strength),
                format!(
                    "Cipher removed on {endpoint}: {} [{}]",
                    cipher.cipher_name, cipher.protocol_name
                ),
                Some(Self::cipher_detail(&cipher)),
                None,
            ));
        }
        for cipher in suites(current, &change.ciphers.added) {
            events.push(event(
                ChangeType::Cipher,
                Self::cipher_added_severity(&cipher.strength),
                format!(
                    "Cipher added on {endpoint}: {} [{}]",
                    cipher.cipher_name, cipher.protocol_name
                ),
                None,
                Some(Self::cipher_detail(&cipher)),
            ));
        }
        if let (Some(before), Some(after)) = (&change.previous_rating, &change.current_rating) {
            let severity = match after.score.cmp(&before.score) {
                Ordering::Less => ChangeSeverity::High,
                Ordering::Greater => ChangeSeverity::Low,
                Ordering::Equal => ChangeSeverity::Medium,
            };
            events.push(event(
                ChangeType::Rating,
                severity,
                format!("Overall rating changed on {endpoint}"),
                Some(Self::overall_rating_detail(
                    &before.grade,
                    Some(i32::from(before.score)),
                )),
                Some(Self::overall_rating_detail(
                    &after.grade,
                    Some(i32::from(after.score)),
                )),
            ));
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::diff::{RatingSnapshot, SetDiff};

    fn snapshot(grade: &str, score: u8) -> Option<RatingSnapshot> {
        Some(RatingSnapshot {
            grade: grade.to_string(),
            score,
        })
    }

    #[test]
    fn address_changes_are_graded_like_the_same_aggregate_change() {
        let mut weak = CipherRecord::new(
            2,
            "TLS 1.0".to_string(),
            "TLS_RSA_WITH_RC4_128_SHA".to_string(),
            "low".to_string(),
            false,
        );
        weak.endpoint = Some("2001:db8::1".to_string());
        // The same suite on another address is not this address's change.
        let mut elsewhere = weak.clone();
        elsewhere.endpoint = Some("2001:db8::2".to_string());
        let current = StoredScanRows {
            ciphers: vec![weak, elsewhere],
            ..Default::default()
        };
        let change = |previous_rating, current_rating| EndpointChange {
            endpoint: "2001:db8::1".to_string(),
            protocols: SetDiff {
                added: vec!["SSLv3".to_string()],
                removed: Vec::new(),
            },
            ciphers: SetDiff {
                added: vec!["TLS 1.0:TLS_RSA_WITH_RC4_128_SHA".to_string()],
                removed: Vec::new(),
            },
            previous_rating,
            current_rating,
        };
        let timestamp = Utc::now();
        for (before, after, rating_severity) in [
            (snapshot("B", 70), snapshot("A", 90), ChangeSeverity::Low),
            (
                snapshot("A", 90),
                snapshot("A-", 90),
                ChangeSeverity::Medium,
            ),
        ] {
            let mut events = Vec::new();
            ChangeTracker::push_endpoint_events(
                &mut events,
                &change(before, after),
                &StoredScanRows::default(),
                &current,
                timestamp,
            );
            let graded: Vec<(&str, &ChangeSeverity)> = events
                .iter()
                .map(|event| (event.description.as_str(), &event.severity))
                .collect();
            assert_eq!(
                graded,
                [
                    (
                        "Protocol added on 2001:db8::1: SSLv3",
                        &ChangeSeverity::High
                    ),
                    (
                        "Cipher added on 2001:db8::1: TLS_RSA_WITH_RC4_128_SHA [TLS 1.0]",
                        &ChangeSeverity::High
                    ),
                    ("Overall rating changed on 2001:db8::1", &rating_severity),
                ]
            );
            assert!(events[1].previous_value.is_none());
            assert!(
                events[1]
                    .current_value
                    .as_deref()
                    .is_some_and(|detail| detail.contains("strength=low"))
            );
        }

        // An address whose grade did not change gets no rating event, and a
        // grade that fell is High.
        for (before, after, expected) in [
            (None, None, Vec::new()),
            (
                snapshot("A", 90),
                snapshot("B", 70),
                vec![ChangeSeverity::High],
            ),
        ] {
            let mut events = Vec::new();
            ChangeTracker::push_endpoint_events(
                &mut events,
                &change(before, after),
                &StoredScanRows::default(),
                &current,
                timestamp,
            );
            let ratings: Vec<ChangeSeverity> = events
                .into_iter()
                .filter(|event| matches!(event.change_type, ChangeType::Rating))
                .map(|event| event.severity)
                .collect();
            assert_eq!(ratings, expected);
        }
    }
}
