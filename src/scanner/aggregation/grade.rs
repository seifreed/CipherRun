// CipherRun - Conservative Aggregation: Grade Aggregation
// Copyright (C) 2024 Marc Rivero López
// Licensed under GPL-3.0

use super::ConservativeAggregator;
use crate::rating::grader::Grade;

/// Map grade to rank where lower rank = worse grade (T→0, APlus→9).
/// Finding the minimum rank IS finding the worst grade.
pub(crate) fn grade_rank(grade: Grade) -> usize {
    match grade {
        Grade::T | Grade::Unverified => 0,
        Grade::M => 1,
        Grade::F => 2,
        Grade::E => 3,
        Grade::D => 4,
        Grade::C => 5,
        Grade::B => 6,
        Grade::AMinus => 7,
        Grade::A => 8,
        Grade::APlus => 9,
    }
}

impl ConservativeAggregator {
    /// Aggregate grade conservatively - take the WORST grade across all IPs.
    ///
    /// The worst grade has the lowest rank number (see `grade_rank`), so
    /// we select the grade with the smallest rank. If two grades have the
    /// same rank, the one with the lower score is worse; a remaining tie
    /// (T and Unverified share a rank) goes to the lowest address. A
    /// successful backend without a rating counts as T when another backend
    /// was graded. `None` when no backend was graded (rating not requested,
    /// e.g. `-p` alone, or `--disable-rating`): there is no grade to report.
    pub(super) fn aggregate_grade_conservative(&self) -> Option<(String, u8)> {
        let mut successful: Vec<_> = self
            .results
            .iter()
            .filter(|(_, result)| result.error.is_none())
            .collect();
        successful.sort_by_key(|(ip, _)| **ip);
        if successful
            .iter()
            .all(|(_, result)| result.scan_result.ssl_rating().is_none())
        {
            return None;
        }

        successful
            .into_iter()
            .map(|(_, result)| {
                result
                    .scan_result
                    .ssl_rating()
                    .map_or((crate::rating::Grade::T, 0), |rating| {
                        (rating.grade, rating.score)
                    })
            })
            .min_by_key(|(grade, score)| (grade_rank(*grade), *score))
            .map(|(grade, score)| (grade.to_string(), score))
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::grade_rank;
    use crate::rating::grader::Grade;

    #[test]
    fn grade_rank_orders_every_grade_from_worst_to_best() {
        let grades = [
            Grade::T,
            Grade::Unverified,
            Grade::M,
            Grade::F,
            Grade::E,
            Grade::D,
            Grade::C,
            Grade::B,
            Grade::AMinus,
            Grade::A,
            Grade::APlus,
        ];

        let ranks: Vec<_> = grades.into_iter().map(grade_rank).collect();
        assert_eq!(ranks, [0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    }
}
