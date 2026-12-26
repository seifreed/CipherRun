// ChangeTracker rating-change detection

use super::*;
use crate::db::analytics::rating_category::{rated, rating_category_rank};

impl ChangeTracker {
    fn rating_detail(rating: &RatingRecord) -> String {
        let mut details = vec![
            format!("score={}", rating.score),
            format!("grade={}", rating.grade.as_deref().unwrap_or("N/A")),
        ];

        if let Some(rationale) = &rating.rationale {
            details.push(format!("rationale={}", rationale));
        }

        details.join(", ")
    }

    pub(super) fn overall_rating_detail(grade: &str, score: Option<i32>) -> String {
        let score = score
            .map(|value| value.to_string())
            .unwrap_or_else(|| "N/A".to_string());
        format!("{grade} ({score})")
    }

    fn rating_change_severity(old: &RatingRecord, new: &RatingRecord) -> ChangeSeverity {
        match new.score.cmp(&old.score) {
            std::cmp::Ordering::Less => ChangeSeverity::High,
            std::cmp::Ordering::Greater => ChangeSeverity::Low,
            // The caller invokes this only when some rating field changed.
            std::cmp::Ordering::Equal => ChangeSeverity::Medium,
        }
    }

    pub(super) async fn detect_rating_changes(
        &self,
        scan1: &ScanRecord,
        scan2: &ScanRecord,
        timestamp: DateTime<Utc>,
    ) -> crate::Result<Vec<ChangeEvent>> {
        let mut changes = Vec::new();

        let scan1_id = scan1
            .scan_id
            .ok_or_else(|| crate::TlsError::DatabaseError("Scan 1 missing scan_id".to_string()))?;
        let scan2_id = scan2
            .scan_id
            .ok_or_else(|| crate::TlsError::DatabaseError("Scan 2 missing scan_id".to_string()))?;

        let ratings1 = self.get_ratings(scan1_id).await?;
        let ratings2 = self.get_ratings(scan2_id).await?;
        // A scan that was not rated (`-p`, `--disable-rating`) stores no rating;
        // it is not evidence that the rating was removed or added.
        if !rated(scan1, &ratings1) || !rated(scan2, &ratings2) {
            #[rustfmt::skip]
            tracing::debug!(event_name = "database.change_tracker.ratings_not_compared", outcome = "rating_data_missing", "A scan has no rating data; rating changes not detected");
            return Ok(changes);
        }

        let ratings1_by_category: std::collections::BTreeMap<String, RatingRecord> = ratings1
            .into_iter()
            .map(|rating| (rating.category.clone(), rating))
            .collect();
        let ratings2_by_category: std::collections::BTreeMap<String, RatingRecord> = ratings2
            .into_iter()
            .map(|rating| (rating.category.clone(), rating))
            .collect();

        let mut categories: Vec<String> = ratings1_by_category
            .keys()
            .cloned()
            .chain(ratings2_by_category.keys().cloned())
            .collect();
        categories.sort_by(|a, b| {
            rating_category_rank(a)
                .cmp(&rating_category_rank(b))
                .then_with(|| a.cmp(b))
        });
        categories.dedup();

        for category in categories {
            match (
                ratings1_by_category.get(&category),
                ratings2_by_category.get(&category),
            ) {
                (Some(old), Some(new))
                    if old.score != new.score
                        || old.grade != new.grade
                        || old.rationale != new.rationale =>
                {
                    changes.push(ChangeEvent {
                        change_type: ChangeType::Rating,
                        severity: Self::rating_change_severity(old, new),
                        description: format!("Rating changed: {}", category),
                        previous_value: Some(Self::rating_detail(old)),
                        current_value: Some(Self::rating_detail(new)),
                        timestamp,
                    });
                }
                (Some(old), None) => {
                    changes.push(ChangeEvent {
                        change_type: ChangeType::Rating,
                        severity: ChangeSeverity::Medium,
                        description: format!("Rating removed: {}", category),
                        previous_value: Some(Self::rating_detail(old)),
                        current_value: None,
                        timestamp,
                    });
                }
                (None, Some(new)) => {
                    changes.push(ChangeEvent {
                        change_type: ChangeType::Rating,
                        severity: ChangeSeverity::Medium,
                        description: format!("Rating added: {}", category),
                        previous_value: None,
                        current_value: Some(Self::rating_detail(new)),
                        timestamp,
                    });
                }
                (Some(_), Some(_)) | (None, None) => {}
            }
        }

        if scan1.overall_grade != scan2.overall_grade || scan1.overall_score != scan2.overall_score
        {
            let severity = match (scan1.overall_score, scan2.overall_score) {
                (Some(old), Some(new)) if new < old => ChangeSeverity::High,
                (Some(old), Some(new)) if new > old => ChangeSeverity::Low,
                _ => ChangeSeverity::Medium,
            };

            changes.push(ChangeEvent {
                change_type: ChangeType::Rating,
                severity,
                description: "Overall rating changed".to_string(),
                previous_value: scan1
                    .overall_grade
                    .clone()
                    .map(|g| Self::overall_rating_detail(&g, scan1.overall_score)),
                current_value: scan2
                    .overall_grade
                    .clone()
                    .map(|g| Self::overall_rating_detail(&g, scan2.overall_score)),
                timestamp,
            });
        }

        Ok(changes)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{DatabaseConfig, connection::BindValue};
    use std::path::PathBuf;

    #[test]
    fn rating_details_format_optional_fields() {
        let rating = RatingRecord {
            rating_id: None,
            scan_id: 1,
            category: "certificate".to_string(),
            score: 90,
            grade: None,
            rationale: Some("Strong certificate".to_string()),
            endpoint: None,
        };

        assert_eq!(
            ChangeTracker::rating_detail(&rating),
            "score=90, grade=N/A, rationale=Strong certificate"
        );
        assert_eq!(ChangeTracker::overall_rating_detail("A", None), "A (N/A)");
    }

    #[tokio::test]
    async fn detect_rating_changes_rejects_scans_without_ids() {
        let db = CipherRunDatabase::new(&DatabaseConfig::sqlite(PathBuf::from(":memory:")))
            .await
            .unwrap();
        let tracker = ChangeTracker::new(Arc::new(db));
        let missing_id = ScanRecord::new("rating-id.test".to_string(), 443);
        let existing_id = ScanRecord {
            scan_id: Some(1),
            ..ScanRecord::new("rating-id.test".to_string(), 443)
        };
        let timestamp = Utc::now();

        let error = tracker
            .detect_rating_changes(&missing_id, &existing_id, timestamp)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("Scan 1 missing scan_id"));

        let error = tracker
            .detect_rating_changes(&existing_id, &missing_id, timestamp)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("Scan 2 missing scan_id"));

        let changes = tracker
            .detect_rating_changes(&existing_id, &existing_id, timestamp)
            .await
            .unwrap();
        assert!(changes.is_empty());
    }

    #[tokio::test]
    async fn detect_rating_changes_preserves_rating_query_errors() {
        let db = CipherRunDatabase::new(&DatabaseConfig::sqlite(PathBuf::from(":memory:")))
            .await
            .unwrap();
        db.pool
            .execute("DROP TABLE ratings", Vec::new())
            .await
            .unwrap();
        let tracker = ChangeTracker::new(Arc::new(db));
        let old_scan = ScanRecord {
            scan_id: Some(1),
            ..ScanRecord::new("rating-query-error.test".to_string(), 443)
        };
        let new_scan = ScanRecord {
            scan_id: Some(2),
            ..ScanRecord::new("rating-query-error.test".to_string(), 443)
        };

        let error = tracker
            .detect_rating_changes(&old_scan, &new_scan, Utc::now())
            .await
            .expect_err("missing ratings table should fail the comparison");
        assert!(error.to_string().contains("Failed to fetch ratings"));
    }

    #[tokio::test]
    async fn detect_rating_changes_reports_category_and_overall_outcomes() {
        let db = CipherRunDatabase::new(&DatabaseConfig::sqlite(PathBuf::from(":memory:")))
            .await
            .unwrap();
        let pool = db.pool();
        let timestamp = Utc::now();
        let mut scan_ids = Vec::new();
        for (grade, score) in [("A", 95_i32), ("B", 85_i32)] {
            let scan_id = pool
                .execute_insert_returning(
                    "INSERT INTO scans (target_hostname, target_port, scan_timestamp, overall_grade, overall_score) VALUES (?, ?, ?, ?, ?)",
                    vec![
                        BindValue::String("ratings.example".to_string()),
                        BindValue::Int32(443),
                        BindValue::DateTime(timestamp),
                        BindValue::String(grade.to_string()),
                        BindValue::Int32(score),
                    ],
                )
            .await
            .unwrap();
            scan_ids.push(scan_id);
        }

        for (scan_id, category, score, grade) in [
            (scan_ids[0], "certificate", 90_i32, Some("A")),
            (scan_ids[0], "protocol", 80_i32, Some("B")),
            (scan_ids[0], "key_exchange", 70_i32, Some("C")),
            (scan_ids[0], "cipher", 60_i32, None),
            (scan_ids[0], "stable", 77_i32, Some("A")),
            (scan_ids[1], "certificate", 80_i32, Some("B")),
            (scan_ids[1], "protocol", 90_i32, Some("A")),
            (scan_ids[1], "key_exchange", 70_i32, Some("B")),
            (scan_ids[1], "new_category", 88_i32, Some("A")),
            (scan_ids[1], "stable", 77_i32, Some("A")),
        ] {
            pool.execute(
                "INSERT INTO ratings (scan_id, category, score, grade) VALUES (?, ?, ?, ?)",
                vec![
                    BindValue::Int64(scan_id),
                    BindValue::String(category.to_string()),
                    BindValue::Int32(score),
                    BindValue::OptString(grade.map(str::to_string)),
                ],
            )
            .await
            .unwrap();
        }
        for (scan_id, rationale) in [
            (scan_ids[0], "previous rationale"),
            (scan_ids[1], "updated rationale"),
        ] {
            pool.execute(
                "INSERT INTO ratings (scan_id, category, score, grade, rationale) VALUES (?, ?, ?, ?, ?)",
                vec![
                    BindValue::Int64(scan_id),
                    BindValue::String("rationale".to_string()),
                    BindValue::Int32(75),
                    BindValue::OptString(Some("A".to_string())),
                    BindValue::OptString(Some(rationale.to_string())),
                ],
            )
            .await
            .unwrap();
        }

        let mut old_scan = ScanRecord::new("ratings.example".to_string(), 443);
        old_scan.scan_id = Some(scan_ids[0]);
        old_scan.overall_grade = Some("A".to_string());
        old_scan.overall_score = Some(95);
        let mut new_scan = ScanRecord::new("ratings.example".to_string(), 443);
        new_scan.scan_id = Some(scan_ids[1]);
        new_scan.overall_grade = Some("B".to_string());
        new_scan.overall_score = Some(85);

        let tracker = ChangeTracker::new(Arc::new(db));
        let changes = tracker
            .detect_rating_changes(&old_scan, &new_scan, timestamp)
            .await
            .unwrap();

        assert_eq!(changes.len(), 7);
        let change_for = |description: &str| {
            changes
                .iter()
                .find(|change| change.description == description)
                .expect("expected rating change")
        };
        assert_eq!(
            change_for("Rating changed: certificate").severity,
            ChangeSeverity::High
        );
        assert_eq!(
            change_for("Rating changed: protocol").severity,
            ChangeSeverity::Low
        );
        assert_eq!(
            change_for("Rating changed: key_exchange").severity,
            ChangeSeverity::Medium
        );
        let rationale_change = change_for("Rating changed: rationale");
        assert_eq!(rationale_change.severity, ChangeSeverity::Medium);
        assert!(
            rationale_change
                .previous_value
                .as_deref()
                .unwrap()
                .contains("rationale=previous rationale")
        );
        assert!(
            rationale_change
                .current_value
                .as_deref()
                .unwrap()
                .contains("rationale=updated rationale")
        );
        assert_eq!(
            change_for("Rating removed: cipher").severity,
            ChangeSeverity::Medium
        );
        assert_eq!(
            change_for("Rating added: new_category").severity,
            ChangeSeverity::Medium
        );
        let overall = change_for("Overall rating changed");
        assert_eq!(overall.severity, ChangeSeverity::High);
        assert_eq!(overall.previous_value.as_deref(), Some("A (95)"));
        assert_eq!(overall.current_value.as_deref(), Some("B (85)"));
    }

    #[tokio::test]
    async fn detect_rating_changes_skips_a_scan_that_was_not_rated() {
        let db = CipherRunDatabase::new(&DatabaseConfig::sqlite(PathBuf::from(":memory:")))
            .await
            .unwrap();
        let pool = db.pool();
        let timestamp = Utc::now();
        let rated_id = pool
            .execute_insert_returning(
                "INSERT INTO scans (target_hostname, target_port, scan_timestamp, overall_grade, overall_score) VALUES (?, ?, ?, ?, ?)",
                vec![
                    BindValue::String("unrated.example".to_string()),
                    BindValue::Int32(443),
                    BindValue::DateTime(timestamp),
                    BindValue::String("A".to_string()),
                    BindValue::Int32(95),
                ],
            )
            .await
            .unwrap();
        pool.execute(
            "INSERT INTO ratings (scan_id, category, score) VALUES (?, ?, ?)",
            vec![
                BindValue::Int64(rated_id),
                BindValue::String("protocol".to_string()),
                BindValue::Int32(100),
            ],
        )
        .await
        .unwrap();
        let mut rated_scan = ScanRecord::new("unrated.example".to_string(), 443);
        rated_scan.scan_id = Some(rated_id);
        rated_scan.overall_grade = Some("A".to_string());
        rated_scan.overall_score = Some(95);
        // A `-p` scan stores no grade, score or category rows.
        let mut unrated_scan = ScanRecord::new("unrated.example".to_string(), 443);
        unrated_scan.scan_id = Some(rated_id + 1);
        // A scan that lost its target before enumerating a suite is graded
        // Unverified (0): its rating was not assessed either.
        let mut unverified_scan = ScanRecord::new("unrated.example".to_string(), 443);
        unverified_scan.scan_id = Some(rated_id);
        unverified_scan.overall_grade = Some("Unverified".to_string());
        unverified_scan.overall_score = Some(0);

        let tracker = ChangeTracker::new(Arc::new(db));
        for (old, new) in [
            (&rated_scan, &unrated_scan),
            (&unrated_scan, &rated_scan),
            (&rated_scan, &unverified_scan),
            (&unverified_scan, &rated_scan),
        ] {
            let changes = tracker
                .detect_rating_changes(old, new, timestamp)
                .await
                .unwrap();
            assert!(changes.is_empty(), "{changes:?}");
        }
    }

    #[tokio::test]
    async fn detect_rating_changes_uses_medium_for_overall_grade_change_without_scores() {
        let db = CipherRunDatabase::new(&DatabaseConfig::sqlite(PathBuf::from(":memory:")))
            .await
            .unwrap();
        let tracker = ChangeTracker::new(Arc::new(db));
        let mut old_scan = ScanRecord::new("ratings.example".to_string(), 443);
        old_scan.scan_id = Some(1);
        old_scan.overall_grade = Some("B".to_string());
        let mut new_scan = ScanRecord::new("ratings.example".to_string(), 443);
        new_scan.scan_id = Some(2);
        new_scan.overall_grade = Some("A".to_string());

        let changes = tracker
            .detect_rating_changes(&old_scan, &new_scan, Utc::now())
            .await
            .unwrap();

        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].severity, ChangeSeverity::Medium);
        assert_eq!(changes[0].previous_value.as_deref(), Some("B (N/A)"));
        assert_eq!(changes[0].current_value.as_deref(), Some("A (N/A)"));
    }

    #[tokio::test]
    async fn detect_rating_changes_marks_improved_overall_score_as_low_severity() {
        let db = CipherRunDatabase::new(&DatabaseConfig::sqlite(PathBuf::from(":memory:")))
            .await
            .unwrap();
        let tracker = ChangeTracker::new(Arc::new(db));
        let mut old_scan = ScanRecord::new("ratings.example".to_string(), 443);
        old_scan.scan_id = Some(1);
        old_scan.overall_grade = Some("B".to_string());
        old_scan.overall_score = Some(85);
        let mut new_scan = ScanRecord::new("ratings.example".to_string(), 443);
        new_scan.scan_id = Some(2);
        new_scan.overall_grade = Some("A".to_string());
        new_scan.overall_score = Some(95);

        let changes = tracker
            .detect_rating_changes(&old_scan, &new_scan, Utc::now())
            .await
            .unwrap();

        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].severity, ChangeSeverity::Low);
        assert_eq!(changes[0].previous_value.as_deref(), Some("B (85)"));
        assert_eq!(changes[0].current_value.as_deref(), Some("A (95)"));
    }
}
