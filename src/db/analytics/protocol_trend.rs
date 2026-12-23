// Protocol Trend Analysis
// Analyzes protocol adoption trends (TLS 1.3, TLS 1.2, legacy) over time

use super::protocol_identity::{is_ssl_protocol, is_tls_version};
use super::trend_analyzer::TrendAnalyzer;
use chrono::{DateTime, Utc};

impl TrendAnalyzer {
    /// Analyze protocol adoption trend over time
    pub async fn analyze_protocol_trend(
        &self,
        hostname: &str,
        port: u16,
        days: i64,
    ) -> crate::Result<super::trend_analyzer::ProtocolTrend> {
        let scans = self.get_scans_in_range(hostname, port, days).await?;

        if scans.is_empty() {
            return Err(crate::TlsError::DatabaseError(
                "No scans found in the specified time range".to_string(),
            ));
        }

        let mut tls13_adoption = Vec::new();
        let mut tls12_usage = Vec::new();
        let mut legacy_protocols = Vec::new();

        for scan in &scans {
            let scan_id = Self::required_scan_id(scan)?;
            let protocols = self.get_protocols(scan_id).await?;
            // A scan that did not test protocols has no protocol rows; counting
            // it as "no TLS 1.3" understates adoption.
            if protocols.is_empty() {
                continue;
            }

            // A scan whose test of the version was inconclusive says nothing
            // about its support, so it is no data point for that version.
            for (version, points) in [("1.3", &mut tls13_adoption), ("1.2", &mut tls12_usage)] {
                let rows = protocols
                    .iter()
                    .filter(|p| is_tls_version(&p.protocol_name, version));
                let enabled = rows.clone().any(|p| p.enabled);
                if enabled || !rows.clone().any(|p| p.inconclusive) {
                    points.push((scan.scan_timestamp, enabled));
                }
            }

            let legacy: Vec<String> = protocols
                .iter()
                .filter(|p| {
                    p.enabled
                        && (is_ssl_protocol(&p.protocol_name)
                            || is_tls_version(&p.protocol_name, "1.0")
                            || is_tls_version(&p.protocol_name, "1.1"))
                })
                .map(|p| p.protocol_name.clone())
                .collect();

            legacy_protocols.push((scan.scan_timestamp, legacy));
        }

        let summary =
            Self::generate_protocol_summary(&tls13_adoption, &tls12_usage, &legacy_protocols);

        Ok(super::trend_analyzer::ProtocolTrend {
            tls13_adoption,
            tls12_usage,
            legacy_protocols,
            summary,
        })
    }

    pub(crate) fn generate_protocol_summary(
        tls13: &[(DateTime<Utc>, bool)],
        tls12: &[(DateTime<Utc>, bool)],
        legacy: &[(DateTime<Utc>, Vec<String>)],
    ) -> String {
        let mut summary = String::new();

        let tls13_count = tls13.iter().filter(|(_, enabled)| *enabled).count();
        let tls13_percentage = if !tls13.is_empty() {
            (tls13_count as f64 / tls13.len() as f64) * 100.0
        } else {
            0.0
        };

        summary.push_str(&format!(
            "TLS 1.3 adoption: {:.1}% ({}/{} scans)\n",
            tls13_percentage,
            tls13_count,
            tls13.len()
        ));

        let tls12_count = tls12.iter().filter(|(_, enabled)| *enabled).count();
        let tls12_percentage = if !tls12.is_empty() {
            (tls12_count as f64 / tls12.len() as f64) * 100.0
        } else {
            0.0
        };

        summary.push_str(&format!(
            "TLS 1.2 usage: {:.1}% ({}/{} scans)\n",
            tls12_percentage,
            tls12_count,
            tls12.len()
        ));

        let legacy_count = legacy
            .iter()
            .filter(|(_, protocols)| !protocols.is_empty())
            .count();
        if legacy_count > 0 {
            summary.push_str(&format!(
                "Legacy protocols detected in {} scans\n",
                legacy_count
            ));
        } else {
            summary.push_str("No legacy protocols detected\n");
        }

        summary
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::super::test_support::{insert_protocol, insert_scan, setup_db};
    use super::super::trend_analyzer::TrendAnalyzer;
    use chrono::{Duration, Utc};

    #[test]
    fn test_generate_protocol_summary() {
        let tls13 = vec![(Utc::now(), true), (Utc::now(), false)];
        let tls12 = vec![(Utc::now(), true), (Utc::now(), true)];
        let legacy = vec![(Utc::now(), vec!["SSLv3".to_string()])];

        let summary = TrendAnalyzer::generate_protocol_summary(&tls13, &tls12, &legacy);
        assert!(summary.contains("TLS 1.3 adoption"));
        assert!(summary.contains("TLS 1.2 usage"));
        assert!(summary.contains("Legacy protocols detected"));
    }

    #[test]
    fn generate_protocol_summary_reports_zero_samples() {
        let summary = TrendAnalyzer::generate_protocol_summary(&[], &[], &[]);

        assert!(summary.contains("TLS 1.3 adoption: 0.0% (0/0 scans)"));
        assert!(summary.contains("TLS 1.2 usage: 0.0% (0/0 scans)"));
        assert!(summary.contains("No legacy protocols detected"));
    }

    #[test]
    fn test_tls_version_matching_is_exact_after_normalization() {
        assert!(super::is_tls_version("TLS 1.3", "1.3"));
        assert!(super::is_tls_version("TLSv1.3", "1.3"));
        assert!(!super::is_tls_version("TLS 1.30", "1.3"));
        assert!(!super::is_tls_version("TLS 1.20", "1.2"));
    }

    #[test]
    fn test_ssl_protocol_matching_is_exact_after_normalization() {
        assert!(super::is_ssl_protocol("SSLv3"));
        assert!(super::is_ssl_protocol("SSL 3.0"));
        assert!(!super::is_ssl_protocol("SSLv300"));
        assert!(!super::is_ssl_protocol("not-SSLv3"));
    }

    #[tokio::test]
    async fn test_protocol_trend_analysis() {
        let db = setup_db("proto-trend").await;
        let hostname = "example.com";
        let port = 443;

        let scan1 = insert_scan(
            &db,
            hostname,
            port,
            Utc::now() - Duration::days(2),
            Some("A"),
            Some(95),
        )
        .await;
        let scan2 = insert_scan(
            &db,
            hostname,
            port,
            Utc::now() - Duration::days(1),
            Some("B"),
            Some(80),
        )
        .await;

        insert_protocol(&db, scan1, "TLS 1.3", true, true).await;
        insert_protocol(&db, scan1, "TLS 1.2", true, false).await;
        insert_protocol(&db, scan2, "TLS 1.2", true, true).await;
        insert_protocol(&db, scan2, "SSLv3", true, false).await;

        let analyzer = TrendAnalyzer::new(db.clone());

        let protocol = analyzer
            .analyze_protocol_trend(hostname, port, 30)
            .await
            .expect("protocol trend should succeed");
        assert!(protocol.summary.contains("TLS 1.3 adoption"));
    }

    #[tokio::test]
    async fn scans_without_protocol_data_are_not_trend_points() {
        let db = setup_db("protocol-trend-unmeasured").await;
        let full = insert_scan(
            &db,
            "phases.example",
            443,
            Utc::now() - Duration::days(2),
            Some("A"),
            Some(95),
        )
        .await;
        insert_scan(
            &db,
            "phases.example",
            443,
            Utc::now() - Duration::days(1),
            Some("A"),
            Some(95),
        )
        .await;
        insert_protocol(&db, full, "TLS 1.3", true, true).await;

        let protocol = TrendAnalyzer::new(db)
            .analyze_protocol_trend("phases.example", 443, 30)
            .await
            .expect("protocol trend should succeed");
        assert_eq!(protocol.tls13_adoption.len(), 1);
        assert!(
            protocol
                .summary
                .contains("TLS 1.3 adoption: 100.0% (1/1 scans)")
        );
    }

    #[tokio::test]
    async fn test_protocol_trend_normalizes_common_protocol_name_variants() {
        let db = setup_db("proto-trend").await;
        let hostname = "variant.example.com";
        let port = 443;
        let scan = insert_scan(
            &db,
            hostname,
            port,
            Utc::now() - Duration::days(1),
            Some("B"),
            Some(80),
        )
        .await;

        insert_protocol(&db, scan, "TLSv1.3", true, true).await;
        insert_protocol(&db, scan, "tlsv1.2", true, false).await;
        insert_protocol(&db, scan, "TLSv1.0", true, false).await;
        insert_protocol(&db, scan, "sslv3", true, false).await;

        let analyzer = TrendAnalyzer::new(db.clone());
        let protocol = analyzer
            .analyze_protocol_trend(hostname, port, 30)
            .await
            .expect("protocol trend should succeed");

        assert_eq!(
            protocol.tls13_adoption,
            vec![(protocol.tls13_adoption[0].0, true)]
        );
        assert_eq!(
            protocol.tls12_usage,
            vec![(protocol.tls12_usage[0].0, true)]
        );
        assert_eq!(
            protocol.legacy_protocols[0].1,
            vec!["TLSv1.0".to_string(), "sslv3".to_string()]
        );
    }

    #[tokio::test]
    async fn protocol_trend_rejects_an_empty_scan_range() {
        let db = setup_db("empty-proto-trend").await;
        let err = TrendAnalyzer::new(db)
            .analyze_protocol_trend("empty.example.com", 443, 30)
            .await
            .expect_err("an empty scan range should be reported");

        assert!(err.to_string().contains("No scans found"));
    }
}
