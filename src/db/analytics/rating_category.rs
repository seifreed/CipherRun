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
