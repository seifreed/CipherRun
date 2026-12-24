// Analytics Module
// Advanced analytics and reporting for historical scan data

pub mod change_tracker;
pub mod cipher_trend;
pub mod dashboard_generator;
pub mod protocol_trend;
pub mod rating_trend;
pub mod scan_comparator;
pub mod trend_analyzer;
pub mod vulnerability_trend;

pub(crate) mod cipher_strength;
pub(crate) mod endpoint_changes;
pub(crate) mod leaf_certificates;
pub(crate) mod protocol_identity;
pub(crate) mod rating_category;
pub(crate) mod revocation_change;
pub(crate) mod severity_label;
pub(crate) mod vulnerability_matching;

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(crate) mod test_support;

pub use change_tracker::{ChangeEvent, ChangeSeverity, ChangeTracker, ChangeType};
pub use dashboard_generator::{
    DashboardData, DashboardGenerator, DashboardSummary, DistributionPoint, IssueItem,
    TimeSeriesPoint,
};
pub use scan_comparator::{
    CertificateDiff, CipherChangeInfo, CipherDetailInfo, CipherDiff, ComparisonSummary,
    EndpointCertificateChange, ProtocolDiff, RatingDiff, ScanComparator, ScanComparison,
    VulnerabilityDiff,
};
pub use trend_analyzer::{
    CipherStrengthTrend, ProtocolTrend, RatingTrend, TrendAnalyzer, TrendDirection, TrendSummary,
    VulnerabilityTrend,
};

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_analytics_reexports_basic() {
        let severity = ChangeSeverity::High;
        assert_eq!(format!("{:?}", severity), "High");

        let direction = TrendDirection::Improving;
        assert_eq!(direction, TrendDirection::Improving);
    }
}
