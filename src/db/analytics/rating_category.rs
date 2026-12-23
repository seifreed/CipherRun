use crate::db::{RatingRecord, ScanRecord};

/// Whether the scan was rated: a rated scan stores an overall grade or score,
/// or category scores. `-p` and `--disable-rating` scans store none of them.
pub(crate) fn rated(scan: &ScanRecord, ratings: &[RatingRecord]) -> bool {
    scan.overall_grade.is_some() || scan.overall_score.is_some() || !ratings.is_empty()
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
    use super::rating_category_rank;

    #[test]
    fn unknown_categories_sort_after_known_categories() {
        assert_eq!(rating_category_rank("certificate"), 0);
        assert_eq!(rating_category_rank("protocol"), 1);
        assert_eq!(rating_category_rank("key_exchange"), 2);
        assert_eq!(rating_category_rank("cipher"), 3);
        assert_eq!(rating_category_rank("unknown"), 4);
    }
}
