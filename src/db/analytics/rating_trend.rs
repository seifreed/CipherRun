// Rating Trend Analysis
// Analyzes security rating scores over time

use super::trend_analyzer::TrendAnalyzer;

impl TrendAnalyzer {
    /// Analyze rating trend over time
    pub async fn analyze_rating_trend(
        &self,
        hostname: &str,
        port: u16,
        days: i64,
    ) -> crate::Result<super::trend_analyzer::RatingTrend> {
        self.analyze_rated_trend(hostname, port, days)
            .await?
            .ok_or_else(|| crate::TlsError::DatabaseError("No rating scores found".to_string()))
    }

    /// Rating trend over the rated scans of the window, or `None` when scans
    /// exist but none was rated (`-p`, `--disable-rating`).
    pub async fn analyze_rated_trend(
        &self,
        hostname: &str,
        port: u16,
        days: i64,
    ) -> crate::Result<Option<super::trend_analyzer::RatingTrend>> {
        let scans = self.get_scans_in_range(hostname, port, days).await?;

        if scans.is_empty() {
            return Err(crate::TlsError::DatabaseError(
                "No scans found in the specified time range".to_string(),
            ));
        }

        let mut data_points = Vec::new();
        let mut scores = Vec::new();

        for scan in &scans {
            // An Unverified scan (target lost before its suites were
            // enumerated) was not assessed: its 0 is not a score.
            if !super::rating_category::rated(scan, &[]) {
                continue;
            }
            if let Some(score) = scan.overall_score {
                if !(0..=100).contains(&score) {
                    return Err(crate::TlsError::DatabaseError(format!(
                        "Invalid rating score for scan {:?}: {score}",
                        scan.scan_id
                    )));
                }
                let score_u8 = score as u8;
                data_points.push((scan.scan_timestamp, score_u8));
                scores.push(score_u8);
            }
        }

        if scores.is_empty() {
            return Ok(None);
        }

        let mean = Self::calculate_mean(&scores);
        let median = Self::calculate_median(&mut scores.clone());
        let std_dev = Self::calculate_std_dev(&scores, mean);
        let direction = Self::determine_trend_direction(&data_points);
        let forecast = Self::forecast_linear(&data_points);

        Ok(Some(super::trend_analyzer::RatingTrend {
            data_points,
            mean,
            median,
            std_dev,
            direction,
            forecast,
        }))
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::super::test_support::{insert_scan, setup_db};
    use super::super::trend_analyzer::TrendAnalyzer;
    use chrono::{Duration, Utc};

    #[tokio::test]
    async fn test_rating_trend_analysis() {
        let db = setup_db("rating-trend").await;
        let hostname = "example.com";
        let port = 443;

        insert_scan(
            &db,
            hostname,
            port,
            Utc::now() - Duration::days(2),
            Some("A"),
            Some(95),
        )
        .await;
        insert_scan(
            &db,
            hostname,
            port,
            Utc::now() - Duration::days(1),
            Some("B"),
            Some(80),
        )
        .await;

        let analyzer = TrendAnalyzer::new(db.clone());

        let rating = analyzer
            .analyze_rating_trend(hostname, port, 30)
            .await
            .expect("rating trend should succeed");
        assert_eq!(rating.data_points.len(), 2);
        assert!(rating.mean > 0.0);
    }

    #[tokio::test]
    async fn test_rating_trend_analysis_uses_all_scans_in_window() {
        let db = setup_db("rating-trend").await;
        let hostname = "example.com";
        let port = 443;

        for i in 0..101 {
            insert_scan(
                &db,
                hostname,
                port,
                Utc::now() - Duration::minutes(i as i64),
                Some("A"),
                Some(100 - i),
            )
            .await;
        }

        let analyzer = TrendAnalyzer::new(db.clone());

        let rating = analyzer
            .analyze_rating_trend(hostname, port, 30)
            .await
            .expect("rating trend should succeed");
        assert_eq!(rating.data_points.len(), 101);
        assert_eq!(
            rating.direction,
            crate::db::analytics::trend_analyzer::TrendDirection::Improving
        );
    }

    #[tokio::test]
    async fn an_unverified_scan_is_left_out_of_the_rating_trend() {
        // Regression: a scan graded Unverified (score 0, rating not
        // assessed) dragged the mean down and read as a degrading trend.
        let db = setup_db("rating-trend-unverified").await;
        let (hostname, port) = ("example.com", 443);
        for (days, grade, score) in [(3, "A", 95), (2, "A", 95), (1, "Unverified", 0)] {
            insert_scan(
                &db,
                hostname,
                port,
                Utc::now() - Duration::days(days),
                Some(grade),
                Some(score),
            )
            .await;
        }
        let rating = TrendAnalyzer::new(db.clone())
            .analyze_rating_trend(hostname, port, 30)
            .await
            .expect("rating trend should succeed");
        assert_eq!(rating.data_points.len(), 2);
        assert_eq!(rating.mean, 95.0);

        // A graded scan stored without a score has no point to chart.
        insert_scan(&db, hostname, port, Utc::now(), Some("B"), None).await;
        let rating = TrendAnalyzer::new(db.clone())
            .analyze_rating_trend(hostname, port, 30)
            .await
            .expect("rating trend should succeed");
        assert_eq!(rating.data_points.len(), 2);
        assert_eq!(rating.mean, 95.0);
        assert_eq!(
            rating.direction,
            crate::db::analytics::trend_analyzer::TrendDirection::Stable
        );

        let only_unverified = setup_db("rating-trend-only-unverified").await;
        insert_scan(
            &only_unverified,
            hostname,
            port,
            Utc::now(),
            Some("Unverified"),
            Some(0),
        )
        .await;
        assert!(
            TrendAnalyzer::new(only_unverified)
                .analyze_rated_trend(hostname, port, 30)
                .await
                .expect("trend query succeeds")
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_rating_trend_rejects_out_of_range_score() {
        let db = setup_db("rating-trend").await;
        let hostname = "example.com";
        let port = 443;

        insert_scan(
            &db,
            hostname,
            port,
            Utc::now() - Duration::days(1),
            Some("A"),
            Some(101),
        )
        .await;

        let analyzer = TrendAnalyzer::new(db.clone());

        let err = analyzer
            .analyze_rating_trend(hostname, port, 30)
            .await
            .expect_err("out-of-range score should fail");

        assert!(err.to_string().contains("Invalid rating score"));
    }

    #[tokio::test]
    async fn rating_trend_rejects_an_empty_scan_range() {
        let db = setup_db("empty-rating-trend").await;
        let err = TrendAnalyzer::new(db)
            .analyze_rating_trend("empty.example.com", 443, 30)
            .await
            .expect_err("an empty scan range should be reported");

        assert!(err.to_string().contains("No scans found"));
    }

    #[tokio::test]
    async fn rating_trend_rejects_scans_without_scores() {
        let db = setup_db("missing-rating-score").await;
        insert_scan(&db, "no-score.example.com", 443, Utc::now(), None, None).await;

        let err = TrendAnalyzer::new(db)
            .analyze_rating_trend("no-score.example.com", 443, 30)
            .await
            .expect_err("a range without scores should be reported");

        assert!(err.to_string().contains("No rating scores found"));
    }

    #[tokio::test]
    async fn rating_trend_propagates_database_query_failures() {
        let db = setup_db("rating-trend-query-failure").await;
        let analyzer = TrendAnalyzer::new(db.clone());
        db.pool().close().await;

        let err = analyzer
            .analyze_rating_trend("closed.example.com", 443, 30)
            .await
            .expect_err("a closed database pool should fail the scan query");

        assert!(matches!(err, crate::TlsError::DatabaseError(_)));
    }
}
