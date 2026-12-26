use crate::db::{RatingRecord, ScanRecord};

/// Whether the scan was rated: a rated scan stores an overall grade or score,
/// or category scores. `-p` and `--disable-rating` scans store none of them.
/// A scan graded Unverified (no certificate retrieved, or no cipher suite
/// enumerated) was not assessed either: its score of 0 and category scores
/// rest on missing data, as SSL Labs gives an assessment that could not
/// finish no grade.
pub(crate) fn rated(scan: &ScanRecord, ratings: &[RatingRecord]) -> bool {
    let unverified = crate::rating::grader::Grade::Unverified.to_string();
    scan.overall_grade.as_deref() != Some(unverified.as_str())
        && (scan.overall_grade.is_some() || scan.overall_score.is_some() || !ratings.is_empty())
}

pub(crate) fn rating_category_rank(category: &str) -> usize {
    match category {
        "certificate" => 0,
        "protocol" => 1,
        "key_exchange" => 2,
        "cipher" => 3,
        _ => 4,
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{rated, rating_category_rank};

    #[test]
    fn an_unverified_scan_was_not_rated() {
        // Regression: a scan that lost its target before the cipher suites
        // were enumerated (grade Unverified, score 0) was compared with the
        // previous B as "Overall rating changed".
        let mut scan = crate::db::ScanRecord::new("example.com".to_string(), 443);
        let category = crate::db::RatingRecord::new(1, "cipher".to_string(), 100);
        assert!(!rated(&scan, &[]));
        assert!(rated(&scan, std::slice::from_ref(&category)));
        scan.overall_grade = Some("B".to_string());
        assert!(rated(&scan, &[]));
        scan.overall_grade = Some("Unverified".to_string());
        scan.overall_score = Some(0);
        assert!(!rated(&scan, &[category]));
    }

    #[test]
    fn unknown_categories_sort_after_known_categories() {
        assert_eq!(rating_category_rank("certificate"), 0);
        assert_eq!(rating_category_rank("protocol"), 1);
        assert_eq!(rating_category_rank("key_exchange"), 2);
        assert_eq!(rating_category_rank("cipher"), 3);
        assert_eq!(rating_category_rank("unknown"), 4);
    }
}
