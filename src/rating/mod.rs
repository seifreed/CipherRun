// Rating module - SSL Labs rating and CVSS scoring

pub mod category_scores;
pub mod cvss;
pub mod grader;
pub mod scoring;

pub use category_scores::KeyExchangeSizes;
pub use cvss::{CvssCalculator, CvssScore, CvssSeverity, TlsVulnerabilityCvss};
pub use grader::Grade;
pub use scoring::{APLUS_MIN_HSTS_MAX_AGE, RatingCalculator, RatingResult};

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_grade_from_score_and_description() {
        let grade = Grade::from_score(97);
        assert_eq!(grade, Grade::A);
        assert!(grade.description().contains("Excellent"));
        assert_eq!(grade.to_string(), "A");
    }

    #[test]
    fn test_cvss_severity_reexport() {
        assert_eq!(CvssSeverity::Critical.as_str(), "Critical");
    }
}
