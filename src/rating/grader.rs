// SSL Labs Grading System - Convert scores to grades

use serde::{Deserialize, Serialize};

/// SSL Labs rating grade
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Grade {
    #[serde(rename = "A+")]
    APlus,
    A,
    #[serde(rename = "A-")]
    AMinus,
    B,
    C,
    D,
    E,
    F,
    T, // Trust issues (certificate)
    M, // Certificate name mismatch
    /// The certificate phase ran but no certificate could be retrieved
    /// (transport/handshake failure), so trust could not be assessed. This is
    /// distinct from `T`: trust is *unknown*, not *failed*.
    Unverified,
}

impl Grade {
    /// Numeric rank: higher = better grade (APlus=9, T=0).
    /// T (untrusted cert) is ranked below M (hostname mismatch) because
    /// a broken trust chain is a more severe failure than a name mismatch.
    pub fn rank(self) -> u8 {
        match self {
            Grade::APlus => 9,
            Grade::A => 8,
            Grade::AMinus => 7,
            Grade::B => 6,
            Grade::C => 5,
            Grade::D => 4,
            Grade::E => 3,
            Grade::F => 2,
            Grade::M => 1,
            // T (definitely untrusted) and Unverified (trust unknown) are both
            // treated as worst-case for conservative aggregation; aggregation
            // tie-breaks equal ranks by score.
            Grade::T | Grade::Unverified => 0,
        }
    }

    /// Get color for grade
    pub fn color(&self) -> &'static str {
        match self {
            Grade::APlus | Grade::A => "green",
            Grade::AMinus | Grade::B => "blue",
            // Unverified is "unknown", not a confirmed failure → warning color.
            Grade::C | Grade::Unverified => "yellow",
            Grade::D | Grade::E => "orange",
            Grade::F | Grade::T | Grade::M => "red",
        }
    }

    /// Get description
    pub fn description(&self) -> &'static str {
        match self {
            Grade::APlus => "Excellent - Best practice security",
            Grade::A => "Excellent - Strong security",
            Grade::AMinus => "Excellent - Minor issues",
            Grade::B => "Good - Adequate security",
            Grade::C => "Fair - Mediocre security",
            Grade::D => "Poor - Weak security",
            Grade::E => "Poor - Very weak security",
            Grade::F => "Failing - Critical security issues",
            Grade::T => "Certificate not trusted",
            Grade::M => "Certificate name mismatch",
            Grade::Unverified => {
                "Certificate or cipher suites could not be retrieved - not assessed"
            }
        }
    }

    /// Highest score that still maps to this grade via [`Grade::from_score`].
    ///
    /// Used to apply SSL Labs grade caps: capping the overall score to
    /// `Grade::B.max_score()` forces an otherwise-higher grade down to B.
    /// A- has no score band (a score of 80 or more is an A), so it does not
    /// cap the score: the A- cap is applied to the grade itself.
    pub fn max_score(self) -> u8 {
        match self {
            Grade::APlus | Grade::A | Grade::AMinus => 100,
            Grade::B => 79,
            Grade::C => 64,
            Grade::D => 49,
            Grade::E => 34,
            Grade::F => 19,
            Grade::T | Grade::M | Grade::Unverified => 0,
        }
    }

    /// Convert score to grade.
    ///
    /// SSL Labs Rating Guide table 1: a score of 80 or more is an A. Neither
    /// "+" nor "-" is a score band: A+ is a bonus for HTTP Strict Transport
    /// Security (see [`crate::rating::RatingCalculator::apply_hsts_bonus`])
    /// and A- a cap for warnings such as missing TLS 1.3 (rating guide 2009e,
    /// 2009r).
    pub fn from_score(score: u8) -> Self {
        match score {
            80..=100 => Grade::A,
            65..=79 => Grade::B,
            50..=64 => Grade::C,
            35..=49 => Grade::D,
            20..=34 => Grade::E,
            _ => Grade::F,
        }
    }
}

impl Ord for Grade {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.rank().cmp(&other.rank())
    }
}

impl PartialOrd for Grade {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl std::fmt::Display for Grade {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Grade::APlus => write!(f, "A+"),
            Grade::A => write!(f, "A"),
            Grade::AMinus => write!(f, "A-"),
            Grade::B => write!(f, "B"),
            Grade::C => write!(f, "C"),
            Grade::D => write!(f, "D"),
            Grade::E => write!(f, "E"),
            Grade::F => write!(f, "F"),
            Grade::T => write!(f, "T"),
            Grade::M => write!(f, "M"),
            Grade::Unverified => write!(f, "Unverified"),
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests_extra {
    use super::*;

    #[test]
    fn test_grade_color_and_description() {
        assert_eq!(Grade::APlus.color(), "green");
        assert!(Grade::APlus.description().contains("Excellent"));
        assert_eq!(Grade::M.color(), "red");
        assert!(Grade::M.description().contains("mismatch"));
    }

    #[test]
    fn test_grade_from_score_boundaries() {
        // A score alone never earns the "+" (SSL Labs awards it for HSTS).
        assert_eq!(Grade::from_score(100), Grade::A);
        assert_eq!(Grade::from_score(95), Grade::A);
        assert_eq!(Grade::from_score(85), Grade::A);
        assert_eq!(Grade::from_score(84), Grade::A);
        assert_eq!(Grade::from_score(80), Grade::A);
        assert_eq!(Grade::from_score(79), Grade::B);
        assert_eq!(Grade::from_score(65), Grade::B);
        assert_eq!(Grade::from_score(50), Grade::C);
        assert_eq!(Grade::from_score(35), Grade::D);
        assert_eq!(Grade::from_score(20), Grade::E);
        assert_eq!(Grade::from_score(0), Grade::F);
    }

    #[test]
    fn test_metadata_for_every_grade() {
        for (grade, label, rank, color, description, max_score) in [
            (
                Grade::APlus,
                "A+",
                9,
                "green",
                "Excellent - Best practice security",
                100,
            ),
            (
                Grade::A,
                "A",
                8,
                "green",
                "Excellent - Strong security",
                100,
            ),
            (
                Grade::AMinus,
                "A-",
                7,
                "blue",
                "Excellent - Minor issues",
                100,
            ),
            (Grade::B, "B", 6, "blue", "Good - Adequate security", 79),
            (Grade::C, "C", 5, "yellow", "Fair - Mediocre security", 64),
            (Grade::D, "D", 4, "orange", "Poor - Weak security", 49),
            (Grade::E, "E", 3, "orange", "Poor - Very weak security", 34),
            (
                Grade::F,
                "F",
                2,
                "red",
                "Failing - Critical security issues",
                19,
            ),
            (Grade::T, "T", 0, "red", "Certificate not trusted", 0),
            (Grade::M, "M", 1, "red", "Certificate name mismatch", 0),
            (
                Grade::Unverified,
                "Unverified",
                0,
                "yellow",
                "Certificate or cipher suites could not be retrieved - not assessed",
                0,
            ),
        ] {
            assert_eq!(grade.to_string(), label);
            assert_eq!(grade.rank(), rank);
            assert_eq!(grade.color(), color);
            assert_eq!(grade.description(), description);
            assert_eq!(grade.max_score(), max_score);

            let json = serde_json::to_string(&grade).expect("serialize grade");
            assert_eq!(json, format!("\"{label}\""));
            assert_eq!(
                serde_json::from_str::<Grade>(&json).expect("deserialize grade"),
                grade
            );
        }
    }

    #[test]
    fn grade_ordering_matches_numeric_rank_for_all_pairs() {
        let grades = [
            Grade::APlus,
            Grade::A,
            Grade::AMinus,
            Grade::B,
            Grade::C,
            Grade::D,
            Grade::E,
            Grade::F,
            Grade::T,
            Grade::M,
            Grade::Unverified,
        ];

        for left in grades {
            for right in grades {
                let expected = left.rank().cmp(&right.rank());
                assert_eq!(left.cmp(&right), expected);
                assert_eq!(left.partial_cmp(&right), Some(expected));
            }
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_from_score() {
        assert_eq!(Grade::from_score(100), Grade::A);
        assert_eq!(Grade::from_score(90), Grade::A);
        assert_eq!(Grade::from_score(82), Grade::A);
        assert_eq!(Grade::from_score(70), Grade::B);
        assert_eq!(Grade::from_score(55), Grade::C);
        assert_eq!(Grade::from_score(40), Grade::D);
        assert_eq!(Grade::from_score(25), Grade::E);
        assert_eq!(Grade::from_score(10), Grade::F);
    }

    #[test]
    fn test_grade_display() {
        assert_eq!(Grade::APlus.to_string(), "A+");
        assert_eq!(Grade::A.to_string(), "A");
        assert_eq!(Grade::AMinus.to_string(), "A-");
        assert_eq!(Grade::B.to_string(), "B");
    }

    #[test]
    fn test_grade_color() {
        assert_eq!(Grade::APlus.color(), "green");
        assert_eq!(Grade::B.color(), "blue");
        assert_eq!(Grade::C.color(), "yellow");
        assert_eq!(Grade::F.color(), "red");
    }

    #[test]
    fn test_grade_display_special_cases() {
        assert_eq!(Grade::T.to_string(), "T");
        assert_eq!(Grade::M.to_string(), "M");
    }

    #[test]
    fn test_grade_description_special_cases() {
        assert!(Grade::T.description().contains("not trusted"));
        assert!(Grade::M.description().contains("mismatch"));
    }

    #[test]
    fn test_grade_color_orange() {
        assert_eq!(Grade::D.color(), "orange");
        assert_eq!(Grade::E.color(), "orange");
    }

    #[test]
    fn test_unverified_grade_is_distinct_from_untrusted() {
        // Unverified (trust unknown) must not claim the cert is "not trusted".
        assert_eq!(Grade::Unverified.to_string(), "Unverified");
        assert!(
            Grade::Unverified
                .description()
                .contains("could not be retrieved")
        );
        assert!(!Grade::Unverified.description().contains("not trusted"));
        // Conservative rank (worst, tied with T) and warning color (unknown, not failure).
        assert_eq!(Grade::Unverified.rank(), 0);
        assert_eq!(Grade::Unverified.color(), "yellow");
        // from_score never yields Unverified or A+ — both are set explicitly upstream.
        for score in 0u8..=100 {
            assert_ne!(Grade::from_score(score), Grade::Unverified);
            assert_ne!(Grade::from_score(score), Grade::APlus);
            assert_ne!(Grade::from_score(score), Grade::AMinus);
        }
    }

    #[test]
    fn test_unverified_grade_serde_roundtrip() {
        let json = serde_json::to_string(&Grade::Unverified).expect("serialize");
        assert_eq!(json, "\"Unverified\"");
        let back: Grade = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, Grade::Unverified);
    }
}
