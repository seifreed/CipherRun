// Trend Analyzer
// Statistical analysis of security posture over time

use crate::db::CipherRunDatabase;
use crate::db::analytics::severity_label::severity_label_rank;
use crate::db::connection::DatabasePool;
use crate::utils::network::canonical_target;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum TrendDirection {
    Improving,
    Degrading,
    Stable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RatingTrend {
    pub data_points: Vec<(DateTime<Utc>, u8)>,
    pub mean: f64,
    pub median: u8,
    pub std_dev: f64,
    pub direction: TrendDirection,
    pub forecast: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnerabilityTrend {
    pub data_points: Vec<(DateTime<Utc>, usize)>,
    pub mean: f64,
    pub median: usize,
    pub severity_distribution: BTreeMap<String, usize>,
    pub direction: TrendDirection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolTrend {
    pub tls13_adoption: Vec<(DateTime<Utc>, bool)>,
    pub tls12_usage: Vec<(DateTime<Utc>, bool)>,
    pub legacy_protocols: Vec<(DateTime<Utc>, Vec<String>)>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CipherStrengthTrend {
    pub data_points: Vec<(DateTime<Utc>, CipherStrengthData)>,
    pub weak_count_trend: TrendDirection,
    pub strong_count_trend: TrendDirection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CipherStrengthData {
    pub weak: usize,
    pub medium: usize,
    pub strong: usize,
}

/// Every trend section of a window, each computed on its own: a section the
/// window has no data for is `None` or empty, with the reason in `no_data`.
#[derive(Debug, Clone, Serialize)]
pub struct TrendSummary {
    pub rating_trend: Option<RatingTrend>,
    pub vulnerability_trend: VulnerabilityTrend,
    pub protocol_trend: ProtocolTrend,
    pub cipher_strength_trend: CipherStrengthTrend,
    /// Section name -> why it has no data point.
    pub no_data: BTreeMap<&'static str, &'static str>,
}

const NO_RATED_SCAN: &str = "No scan in this period was rated (-p or --disable-rating).";
const NO_VULNERABILITY_CHECK: &str =
    "No scan in this period ran vulnerability checks (-U or a named check).";
const NO_PROTOCOL_TEST: &str = "No scan in this period tested protocols.";
const NO_CIPHER_ENUMERATION: &str = "No scan in this period enumerated cipher suites.";

/// Minimum absolute regression slope (counts per scan) before a count series is
/// classified as trending rather than stable. Below this, noise dominates.
const COUNT_TREND_SLOPE_THRESHOLD: f64 = 0.1;

pub struct TrendAnalyzer {
    db: Arc<CipherRunDatabase>,
}

impl TrendAnalyzer {
    pub fn new(db: Arc<CipherRunDatabase>) -> Self {
        Self { db }
    }

    /// Fetch scans within a time window and return them in chronological order.
    pub(crate) async fn get_scans_in_range(
        &self,
        hostname: &str,
        port: u16,
        days: i64,
    ) -> crate::Result<Vec<crate::db::ScanRecord>> {
        let cutoff = cutoff_days_ago(days)?;
        self.db.get_scan_history_since(hostname, port, cutoff).await
    }

    pub(super) fn required_scan_id(scan: &crate::db::ScanRecord) -> crate::Result<i64> {
        scan.scan_id.ok_or_else(|| {
            crate::TlsError::DatabaseError("Scan history row is missing its scan ID".to_string())
        })
    }

    /// Every trend section for the window. Only a window without any scan,
    /// or a database failure, is an error; a section without data is not.
    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(
            event_name = "database.operation",
            operation = "trend_summary.generate"
        )
    )]
    pub async fn trend_summary(
        &self,
        hostname: &str,
        port: u16,
        days: i64,
    ) -> crate::Result<TrendSummary> {
        let rating_trend = self.analyze_rated_trend(hostname, port, days).await?;
        let vulnerability_trend = self
            .analyze_vulnerability_trend(hostname, port, days)
            .await?;
        let protocol_trend = self.analyze_protocol_trend(hostname, port, days).await?;
        let cipher_strength_trend = self
            .analyze_cipher_strength_trend(hostname, port, days)
            .await?;
        let protocols_tested = !protocol_trend.legacy_protocols.is_empty();
        let no_data = [
            ("rating_trend", rating_trend.is_none(), NO_RATED_SCAN),
            (
                "vulnerability_trend",
                vulnerability_trend.data_points.is_empty(),
                NO_VULNERABILITY_CHECK,
            ),
            ("protocol_trend", !protocols_tested, NO_PROTOCOL_TEST),
            (
                "cipher_strength_trend",
                cipher_strength_trend.data_points.is_empty(),
                NO_CIPHER_ENUMERATION,
            ),
        ]
        .into_iter()
        .filter(|(_, missing, _)| *missing)
        .map(|(section, _, reason)| (section, reason))
        .collect();
        Ok(TrendSummary {
            rating_trend,
            vulnerability_trend,
            protocol_trend,
            cipher_strength_trend,
            no_data,
        })
    }

    /// Generate comprehensive trend report
    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(event_name = "database.operation", operation = "trend_report.generate")
    )]
    pub async fn generate_trend_report(
        &self,
        hostname: &str,
        port: u16,
        days: i64,
    ) -> crate::Result<String> {
        let mut report = String::new();

        report.push_str("╔════════════════════════════════════════════════════════════════════╗\n");
        report.push_str("║                        TREND ANALYSIS REPORT                       ║\n");
        report
            .push_str("╚════════════════════════════════════════════════════════════════════╝\n\n");

        report.push_str(&format!("Target: {}\n", canonical_target(hostname, port)));
        report.push_str(&format!("Period: Last {} days\n", days));
        report.push_str(&format!(
            "Generated: {}\n\n",
            Utc::now().format("%Y-%m-%d %H:%M:%S UTC")
        ));

        // Rating trend
        match self.analyze_rated_trend(hostname, port, days).await {
            Ok(None) => {
                report.push_str("RATING TREND\n");
                report.push_str(
                    "───────────────────────────────────────────────────────────────────\n",
                );
                report.push_str(&format!("{NO_RATED_SCAN}\n\n"));
            }
            Ok(Some(rating_trend)) => {
                report.push_str("RATING TREND\n");
                report.push_str(
                    "───────────────────────────────────────────────────────────────────\n",
                );
                report.push_str(&format!(
                    "Data points:   {}\n",
                    rating_trend.data_points.len()
                ));
                report.push_str(&format!("Mean score:    {:.2}\n", rating_trend.mean));
                report.push_str(&format!("Median score:  {}\n", rating_trend.median));
                report.push_str(&format!("Std deviation: {:.2}\n", rating_trend.std_dev));
                report.push_str(&format!("Trend:         {:?}\n", rating_trend.direction));
                if let Some(forecast) = rating_trend.forecast {
                    report.push_str(&format!("Forecast:      {}\n", forecast));
                }
                report.push('\n');
            }
            Err(e) => {
                report.push_str(&format!("Rating trend analysis failed: {}\n\n", e));
            }
        }

        // Vulnerability trend
        match self.analyze_vulnerability_trend(hostname, port, days).await {
            Ok(vuln_trend) if vuln_trend.data_points.is_empty() => {
                report.push_str("VULNERABILITY TREND\n");
                report.push_str(
                    "───────────────────────────────────────────────────────────────────\n",
                );
                report.push_str(&format!("{NO_VULNERABILITY_CHECK}\n\n"));
            }
            Ok(vuln_trend) => {
                report.push_str("VULNERABILITY TREND\n");
                report.push_str(
                    "───────────────────────────────────────────────────────────────────\n",
                );
                report.push_str(&format!(
                    "Data points:   {}\n",
                    vuln_trend.data_points.len()
                ));
                report.push_str(&format!("Mean count:    {:.2}\n", vuln_trend.mean));
                report.push_str(&format!("Median count:  {}\n", vuln_trend.median));
                report.push_str(&format!("Trend:         {:?}\n", vuln_trend.direction));
                report.push_str("\nSeverity Distribution:\n");
                let mut severity_distribution: Vec<_> =
                    vuln_trend.severity_distribution.iter().collect();
                severity_distribution.sort_by_key(|(severity, _)| severity_sort_rank(severity));
                for (severity, count) in severity_distribution {
                    report.push_str(&format!("  {}: {}\n", severity, count));
                }
                report.push('\n');
            }
            Err(e) => {
                report.push_str(&format!("Vulnerability trend analysis failed: {}\n\n", e));
            }
        }

        // Protocol trend
        match self.analyze_protocol_trend(hostname, port, days).await {
            Ok(protocol_trend) => {
                report.push_str("PROTOCOL TREND\n");
                report.push_str(
                    "───────────────────────────────────────────────────────────────────\n",
                );
                report.push_str(&protocol_trend.summary);
                report.push('\n');
            }
            Err(e) => {
                report.push_str(&format!("Protocol trend analysis failed: {}\n\n", e));
            }
        }

        // Cipher strength trend
        match self
            .analyze_cipher_strength_trend(hostname, port, days)
            .await
        {
            Ok(cipher_trend) => {
                report.push_str("CIPHER STRENGTH TREND\n");
                report.push_str(
                    "───────────────────────────────────────────────────────────────────\n",
                );
                report.push_str(&format!(
                    "Data points:      {}\n",
                    cipher_trend.data_points.len()
                ));
                report.push_str(&format!(
                    "Weak ciphers:     {:?}\n",
                    cipher_trend.weak_count_trend
                ));
                report.push_str(&format!(
                    "Strong ciphers:   {:?}\n",
                    cipher_trend.strong_count_trend
                ));

                if let Some((_, latest)) = cipher_trend.data_points.last() {
                    report.push_str("\nLatest distribution:\n");
                    report.push_str(&format!("  Weak:   {}\n", latest.weak));
                    report.push_str(&format!("  Medium: {}\n", latest.medium));
                    report.push_str(&format!("  Strong: {}\n", latest.strong));
                }
                report.push('\n');
            }
            Err(e) => {
                report.push_str(&format!("Cipher strength trend analysis failed: {}\n\n", e));
            }
        }

        Ok(report)
    }

    // Statistical helper methods

    pub(crate) fn calculate_mean(values: &[u8]) -> f64 {
        if values.is_empty() {
            return 0.0;
        }
        values.iter().map(|&v| v as f64).sum::<f64>() / values.len() as f64
    }

    pub(crate) fn calculate_median(values: &mut [u8]) -> u8 {
        if values.is_empty() {
            return 0;
        }
        values.sort_unstable();
        let mid = values.len() / 2;
        if values.len().is_multiple_of(2) {
            let lower = values[mid - 1] as u16;
            let upper = values[mid] as u16;
            ((lower + upper) / 2) as u8
        } else {
            values[mid]
        }
    }

    pub(crate) fn calculate_usize_median(values: &mut [usize]) -> usize {
        if values.is_empty() {
            return 0;
        }
        values.sort_unstable();
        let mid = values.len() / 2;
        if values.len().is_multiple_of(2) {
            let lower = values[mid - 1] as u128;
            let upper = values[mid] as u128;
            ((lower + upper) / 2) as usize
        } else {
            values[mid]
        }
    }

    pub(crate) fn calculate_std_dev(values: &[u8], mean: f64) -> f64 {
        if values.len() <= 1 {
            return 0.0;
        }
        let variance = values
            .iter()
            .map(|&v| {
                let diff = v as f64 - mean;
                diff * diff
            })
            .sum::<f64>()
            / (values.len() - 1) as f64;
        variance.sqrt()
    }

    pub(crate) fn determine_trend_direction(data_points: &[(DateTime<Utc>, u8)]) -> TrendDirection {
        if data_points.len() < 2 {
            return TrendDirection::Stable;
        }

        let ordered = ordered_data_points(data_points);

        // Simple linear regression to determine slope
        let n = ordered.len() as f64;
        let mut sum_x = 0.0;
        let mut sum_y = 0.0;
        let mut sum_xy = 0.0;
        let mut sum_x2 = 0.0;

        for (i, (_, y)) in ordered.iter().enumerate() {
            let x = i as f64;
            let y_val = *y as f64;
            sum_x += x;
            sum_y += y_val;
            sum_xy += x * y_val;
            sum_x2 += x * x;
        }

        let numerator = n * sum_xy - sum_x * sum_y;
        let denominator = n * sum_x2 - sum_x * sum_x;
        let slope = numerator / denominator;

        if slope > 0.5 {
            TrendDirection::Improving
        } else if slope < -0.5 {
            TrendDirection::Degrading
        } else {
            TrendDirection::Stable
        }
    }

    /// Linear-regression slope of an integer count series over time.
    /// Returns `None` when there are fewer than two points to fit a line.
    fn usize_trend_slope(data_points: &[(DateTime<Utc>, usize)]) -> Option<f64> {
        if data_points.len() < 2 {
            return None;
        }

        let ordered = ordered_data_points(data_points);

        let n = ordered.len() as f64;
        let mut sum_x = 0.0;
        let mut sum_y = 0.0;
        let mut sum_xy = 0.0;
        let mut sum_x2 = 0.0;

        for (i, (_, y)) in ordered.iter().enumerate() {
            let x = i as f64;
            let y_val = *y as f64;
            sum_x += x;
            sum_y += y_val;
            sum_xy += x * y_val;
            sum_x2 += x * x;
        }

        let numerator = n * sum_xy - sum_x * sum_y;
        let denominator = n * sum_x2 - sum_x * sum_x;
        Some(numerator / denominator)
    }

    /// Trend direction for counts where *fewer is better* (vulnerabilities, weak ciphers):
    /// a decreasing count is improving.
    pub(crate) fn determine_usize_trend_direction(
        data_points: &[(DateTime<Utc>, usize)],
    ) -> TrendDirection {
        let Some(slope) = Self::usize_trend_slope(data_points) else {
            return TrendDirection::Stable;
        };

        if slope < -COUNT_TREND_SLOPE_THRESHOLD {
            TrendDirection::Improving
        } else if slope > COUNT_TREND_SLOPE_THRESHOLD {
            TrendDirection::Degrading
        } else {
            TrendDirection::Stable
        }
    }

    /// Trend direction for counts where *more is better* (strong ciphers):
    /// an increasing count is improving.
    pub(crate) fn determine_usize_trend_direction_higher_is_better(
        data_points: &[(DateTime<Utc>, usize)],
    ) -> TrendDirection {
        let Some(slope) = Self::usize_trend_slope(data_points) else {
            return TrendDirection::Stable;
        };

        if slope > COUNT_TREND_SLOPE_THRESHOLD {
            TrendDirection::Improving
        } else if slope < -COUNT_TREND_SLOPE_THRESHOLD {
            TrendDirection::Degrading
        } else {
            TrendDirection::Stable
        }
    }

    pub(crate) fn forecast_linear(data_points: &[(DateTime<Utc>, u8)]) -> Option<u8> {
        if data_points.len() < 2 {
            return None;
        }

        let ordered = ordered_data_points(data_points);

        // Linear regression
        let n = ordered.len() as f64;
        let mut sum_x = 0.0;
        let mut sum_y = 0.0;
        let mut sum_xy = 0.0;
        let mut sum_x2 = 0.0;

        for (i, (_, y)) in ordered.iter().enumerate() {
            let x = i as f64;
            let y_val = *y as f64;
            sum_x += x;
            sum_y += y_val;
            sum_xy += x * y_val;
            sum_x2 += x * x;
        }

        let numerator = n * sum_xy - sum_x * sum_y;
        let denominator = n * sum_x2 - sum_x * sum_x;
        let slope = numerator / denominator;
        let intercept = (sum_y - slope * sum_x) / n;

        // Forecast next point
        let next_x = data_points.len() as f64;
        let forecast = slope * next_x + intercept;

        let forecast = forecast.clamp(0.0, 100.0).round();
        Some(forecast as u8)
    }

    // Database helper methods

    pub(crate) async fn get_vulnerabilities(
        &self,
        scan_id: i64,
    ) -> crate::Result<Vec<crate::db::VulnerabilityRecord>> {
        use crate::db::VulnerabilityRecord;

        match self.db.pool() {
            DatabasePool::Postgres(pool) => {
                let vulns = sqlx::query_as::<_, VulnerabilityRecord>(
                    "SELECT vuln_id, scan_id, vulnerability_type, severity, description, cve_id, affected_component FROM vulnerabilities WHERE scan_id = $1"
                )
                .bind(scan_id)
                .fetch_all(pool)
                .await
                .map_err(|e| crate::TlsError::DatabaseError(format!("Failed to fetch vulnerabilities: {}", e)))?;
                Ok(vulns)
            }
            DatabasePool::Sqlite(pool) => {
                let vulns = sqlx::query_as::<_, VulnerabilityRecord>(
                    "SELECT vuln_id, scan_id, vulnerability_type, severity, description, cve_id, affected_component FROM vulnerabilities WHERE scan_id = ?"
                )
                .bind(scan_id)
                .fetch_all(pool)
                .await
                .map_err(|e| crate::TlsError::DatabaseError(format!("Failed to fetch vulnerabilities: {}", e)))?;
                Ok(vulns)
            }
        }
    }

    pub(crate) async fn get_protocols(
        &self,
        scan_id: i64,
    ) -> crate::Result<Vec<crate::db::ProtocolRecord>> {
        use crate::db::ProtocolRecord;

        match self.db.pool() {
            DatabasePool::Postgres(pool) => {
                let protocols = sqlx::query_as::<_, ProtocolRecord>(
                    "SELECT protocol_id, scan_id, protocol_name, enabled, preferred, inconclusive, cipher_list_incomplete FROM protocols WHERE scan_id = $1 AND endpoint IS NULL"
                )
                .bind(scan_id)
                .fetch_all(pool)
                .await
                .map_err(|e| crate::TlsError::DatabaseError(format!("Failed to fetch protocols: {}", e)))?;
                Ok(protocols)
            }
            DatabasePool::Sqlite(pool) => {
                let protocols = sqlx::query_as::<_, ProtocolRecord>(
                    "SELECT protocol_id, scan_id, protocol_name, enabled, preferred, inconclusive, cipher_list_incomplete FROM protocols WHERE scan_id = ? AND endpoint IS NULL"
                )
                .bind(scan_id)
                .fetch_all(pool)
                .await
                .map_err(|e| crate::TlsError::DatabaseError(format!("Failed to fetch protocols: {}", e)))?;
                Ok(protocols)
            }
        }
    }

    pub(crate) async fn get_ciphers(
        &self,
        scan_id: i64,
    ) -> crate::Result<Vec<crate::db::CipherRecord>> {
        use crate::db::CipherRecord;

        match self.db.pool() {
            DatabasePool::Postgres(pool) => {
                let ciphers = sqlx::query_as::<_, CipherRecord>(
                    "SELECT cipher_id, scan_id, protocol_name, cipher_name, key_exchange, authentication, encryption, mac, bits, forward_secrecy, strength FROM cipher_suites WHERE scan_id = $1 AND endpoint IS NULL"
                )
                .bind(scan_id)
                .fetch_all(pool)
                .await
                .map_err(|e| crate::TlsError::DatabaseError(format!("Failed to fetch ciphers: {}", e)))?;
                Ok(ciphers)
            }
            DatabasePool::Sqlite(pool) => {
                let ciphers = sqlx::query_as::<_, CipherRecord>(
                    "SELECT cipher_id, scan_id, protocol_name, cipher_name, key_exchange, authentication, encryption, mac, bits, forward_secrecy, strength FROM cipher_suites WHERE scan_id = ? AND endpoint IS NULL"
                )
                .bind(scan_id)
                .fetch_all(pool)
                .await
                .map_err(|e| crate::TlsError::DatabaseError(format!("Failed to fetch ciphers: {}", e)))?;
                Ok(ciphers)
            }
        }
    }
}

pub(crate) fn cutoff_days_ago(days: i64) -> crate::Result<DateTime<Utc>> {
    if days <= 0 {
        return Err(crate::TlsError::InvalidInput {
            message: format!("Days must be positive: {days}"),
        });
    }
    let duration = Duration::try_days(days).ok_or_else(|| crate::TlsError::InvalidInput {
        message: format!("Days value is too large: {days}"),
    })?;
    Utc::now()
        .checked_sub_signed(duration)
        .ok_or_else(|| crate::TlsError::InvalidInput {
            message: format!("Days value is too large: {days}"),
        })
}

fn ordered_data_points<T: Clone>(data_points: &[(DateTime<Utc>, T)]) -> Vec<(DateTime<Utc>, T)> {
    let mut ordered = data_points.to_vec();
    ordered.sort_by_key(|a| a.0);
    ordered
}

fn severity_sort_rank(severity: &str) -> usize {
    severity_label_rank(severity)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "trend_analyzer_tests.rs"]
mod tests;
