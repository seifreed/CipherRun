// CVSS (Common Vulnerability Scoring System) v3.1 scoring
// For detailed vulnerability assessment
// Reference: https://www.first.org/cvss/v3.1/specification-document

use serde::{Deserialize, Serialize};

/// CVSS v3.1 Base Score Metrics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CvssScore {
    pub base_score: f64,
    pub temporal_score: Option<f64>,
    pub environmental_score: Option<f64>,
    pub base_metrics: BaseMetrics,
    pub severity: CvssSeverity,
    pub vector_string: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CvssSeverity {
    None,     // 0.0
    Low,      // 0.1 - 3.9
    Medium,   // 4.0 - 6.9
    High,     // 7.0 - 8.9
    Critical, // 9.0 - 10.0
}

impl CvssSeverity {
    pub fn from_score(score: f64) -> Self {
        match score {
            s if s < 0.0 => {
                let event_name = "rating.cvss.score.invalid";
                let fallback = "none";
                let message = "Negative CVSS score treated as None";
                tracing::warn!(event_name, score = s, fallback, message);
                CvssSeverity::None
            }
            0.0 => CvssSeverity::None,
            s if s < 4.0 => CvssSeverity::Low,
            s if s < 7.0 => CvssSeverity::Medium,
            s if s < 9.0 => CvssSeverity::High,
            _ => CvssSeverity::Critical,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            CvssSeverity::None => "None",
            CvssSeverity::Low => "Low",
            CvssSeverity::Medium => "Medium",
            CvssSeverity::High => "High",
            CvssSeverity::Critical => "Critical",
        }
    }
}

/// CVSS Base Metrics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaseMetrics {
    // Exploitability Metrics
    pub attack_vector: AttackVector,
    pub attack_complexity: AttackComplexity,
    pub privileges_required: PrivilegesRequired,
    pub user_interaction: UserInteraction,
    pub scope: Scope,

    // Impact Metrics
    pub confidentiality_impact: Impact,
    pub integrity_impact: Impact,
    pub availability_impact: Impact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttackVector {
    Network,  // N - 0.85
    Adjacent, // A - 0.62
    Local,    // L - 0.55
    Physical, // P - 0.2
}

impl AttackVector {
    pub fn score(&self) -> f64 {
        match self {
            AttackVector::Network => 0.85,
            AttackVector::Adjacent => 0.62,
            AttackVector::Local => 0.55,
            AttackVector::Physical => 0.2,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            AttackVector::Network => "N",
            AttackVector::Adjacent => "A",
            AttackVector::Local => "L",
            AttackVector::Physical => "P",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttackComplexity {
    Low,  // L - 0.77
    High, // H - 0.44
}

impl AttackComplexity {
    pub fn score(&self) -> f64 {
        match self {
            AttackComplexity::Low => 0.77,
            AttackComplexity::High => 0.44,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            AttackComplexity::Low => "L",
            AttackComplexity::High => "H",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrivilegesRequired {
    None, // N - 0.85 (unchanged) / 0.85 (changed)
    Low,  // L - 0.62 (unchanged) / 0.68 (changed)
    High, // H - 0.27 (unchanged) / 0.50 (changed)
}

impl PrivilegesRequired {
    pub fn score(&self, scope_changed: bool) -> f64 {
        match (self, scope_changed) {
            (PrivilegesRequired::None, _) => 0.85,
            (PrivilegesRequired::Low, false) => 0.62,
            (PrivilegesRequired::Low, true) => 0.68,
            (PrivilegesRequired::High, false) => 0.27,
            (PrivilegesRequired::High, true) => 0.50,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            PrivilegesRequired::None => "N",
            PrivilegesRequired::Low => "L",
            PrivilegesRequired::High => "H",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UserInteraction {
    None,     // N - 0.85
    Required, // R - 0.62
}

impl UserInteraction {
    pub fn score(&self) -> f64 {
        match self {
            UserInteraction::None => 0.85,
            UserInteraction::Required => 0.62,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            UserInteraction::None => "N",
            UserInteraction::Required => "R",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scope {
    Unchanged, // U
    Changed,   // C
}

impl Scope {
    pub fn is_changed(&self) -> bool {
        matches!(self, Scope::Changed)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Scope::Unchanged => "U",
            Scope::Changed => "C",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Impact {
    None, // N - 0.0
    Low,  // L - 0.22
    High, // H - 0.56
}

impl Impact {
    pub fn score(&self) -> f64 {
        match self {
            Impact::None => 0.0,
            Impact::Low => 0.22,
            Impact::High => 0.56,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Impact::None => "N",
            Impact::Low => "L",
            Impact::High => "H",
        }
    }
}

/// CVSS v3.1 Roundup (specification Appendix A): round `input` up to one
/// decimal place using integer scaling, so floating-point representation error
/// in the formula does not push an exact tenth up to the next one.
fn roundup_one_decimal(input: f64) -> f64 {
    ((input * 10.0) - 1e-10).ceil() / 10.0
}

/// CVSS Calculator
pub struct CvssCalculator;

impl CvssCalculator {
    /// Calculate CVSS base score from metrics
    pub fn calculate_base_score(metrics: &BaseMetrics) -> f64 {
        // Impact Sub Score (ISS)
        let iss_base = 1.0
            - ((1.0 - metrics.confidentiality_impact.score())
                * (1.0 - metrics.integrity_impact.score())
                * (1.0 - metrics.availability_impact.score()));

        let impact = if metrics.scope.is_changed() {
            7.52 * (iss_base - 0.029) - 3.25 * (iss_base - 0.02).powi(15)
        } else {
            6.42 * iss_base
        };

        // If Impact <= 0, Base Score is 0
        if impact <= 0.0 {
            return 0.0;
        }

        // Exploitability Sub Score
        let exploitability = 8.22
            * metrics.attack_vector.score()
            * metrics.attack_complexity.score()
            * metrics
                .privileges_required
                .score(metrics.scope.is_changed())
            * metrics.user_interaction.score();

        // Base Score (CVSS v3.1 specification):
        // Scope Changed:   Roundup(min[1.08 × (Impact + Exploitability), 10])
        // Scope Unchanged: Roundup(min[(Impact + Exploitability), 10])
        let base_score = if metrics.scope.is_changed() {
            ((impact + exploitability) * 1.08).min(10.0)
        } else {
            (impact + exploitability).min(10.0)
        };

        // Round up to 1 decimal place using the CVSS v3.1 Roundup (spec
        // Appendix A). A naive `(x * 10).ceil() / 10` bumps an exact tenth to
        // the next one when floating-point error overshoots it (a true 6.0
        // computed as 6.0000000001 would round to 6.1), which can also flip the
        // severity band. The integer-scaling form absorbs that error.
        roundup_one_decimal(base_score)
    }

    /// Generate CVSS vector string
    pub fn generate_vector_string(metrics: &BaseMetrics) -> String {
        format!(
            "CVSS:3.1/AV:{}/AC:{}/PR:{}/UI:{}/S:{}/C:{}/I:{}/A:{}",
            metrics.attack_vector.as_str(),
            metrics.attack_complexity.as_str(),
            metrics.privileges_required.as_str(),
            metrics.user_interaction.as_str(),
            metrics.scope.as_str(),
            metrics.confidentiality_impact.as_str(),
            metrics.integrity_impact.as_str(),
            metrics.availability_impact.as_str()
        )
    }

    /// Calculate complete CVSS score
    pub fn calculate(metrics: BaseMetrics) -> CvssScore {
        let base_score = Self::calculate_base_score(&metrics);
        let severity = CvssSeverity::from_score(base_score);
        let vector_string = Self::generate_vector_string(&metrics);

        CvssScore {
            base_score,
            temporal_score: None,
            environmental_score: None,
            base_metrics: metrics,
            severity,
            vector_string,
        }
    }
}

/// Pre-defined CVSS scores for common TLS vulnerabilities
pub struct TlsVulnerabilityCvss;

impl TlsVulnerabilityCvss {
    /// CVSS for Heartbleed (CVE-2014-0160)
    pub fn heartbleed() -> CvssScore {
        let metrics = BaseMetrics {
            attack_vector: AttackVector::Network,
            attack_complexity: AttackComplexity::Low,
            privileges_required: PrivilegesRequired::None,
            user_interaction: UserInteraction::None,
            scope: Scope::Unchanged,
            confidentiality_impact: Impact::High,
            integrity_impact: Impact::None,
            availability_impact: Impact::None,
        };
        CvssCalculator::calculate(metrics)
    }

    /// CVSS for POODLE (CVE-2014-3566)
    pub fn poodle() -> CvssScore {
        let metrics = BaseMetrics {
            attack_vector: AttackVector::Network,
            attack_complexity: AttackComplexity::High,
            privileges_required: PrivilegesRequired::None,
            user_interaction: UserInteraction::Required,
            scope: Scope::Unchanged,
            confidentiality_impact: Impact::Low,
            integrity_impact: Impact::None,
            availability_impact: Impact::None,
        };
        CvssCalculator::calculate(metrics)
    }

    /// CVSS for BEAST (CVE-2011-3389)
    pub fn beast() -> CvssScore {
        let metrics = BaseMetrics {
            attack_vector: AttackVector::Network,
            attack_complexity: AttackComplexity::High,
            privileges_required: PrivilegesRequired::None,
            user_interaction: UserInteraction::Required,
            scope: Scope::Unchanged,
            confidentiality_impact: Impact::Low,
            integrity_impact: Impact::None,
            availability_impact: Impact::None,
        };
        CvssCalculator::calculate(metrics)
    }

    /// CVSS for ROBOT (CVE-2017-17382 and the other vendor CVEs in `ROBOT_CVES`)
    pub fn robot() -> CvssScore {
        let metrics = BaseMetrics {
            attack_vector: AttackVector::Network,
            attack_complexity: AttackComplexity::High,
            privileges_required: PrivilegesRequired::None,
            user_interaction: UserInteraction::None,
            scope: Scope::Unchanged,
            confidentiality_impact: Impact::High,
            integrity_impact: Impact::None,
            availability_impact: Impact::None,
        };
        CvssCalculator::calculate(metrics)
    }

    /// CVSS for DROWN (CVE-2016-0800)
    pub fn drown() -> CvssScore {
        let metrics = BaseMetrics {
            attack_vector: AttackVector::Network,
            attack_complexity: AttackComplexity::High,
            privileges_required: PrivilegesRequired::None,
            user_interaction: UserInteraction::None,
            scope: Scope::Unchanged,
            confidentiality_impact: Impact::High,
            integrity_impact: Impact::None,
            availability_impact: Impact::None,
        };
        CvssCalculator::calculate(metrics)
    }

    /// CVSS for FREAK (CVE-2015-0204)
    pub fn freak() -> CvssScore {
        let metrics = BaseMetrics {
            attack_vector: AttackVector::Network,
            attack_complexity: AttackComplexity::High,
            privileges_required: PrivilegesRequired::None,
            user_interaction: UserInteraction::None,
            scope: Scope::Unchanged,
            confidentiality_impact: Impact::High,
            integrity_impact: Impact::None,
            availability_impact: Impact::None,
        };
        CvssCalculator::calculate(metrics)
    }

    /// CVSS for LOGJAM (CVE-2015-4000)
    pub fn logjam() -> CvssScore {
        let metrics = BaseMetrics {
            attack_vector: AttackVector::Network,
            attack_complexity: AttackComplexity::High,
            privileges_required: PrivilegesRequired::None,
            user_interaction: UserInteraction::None,
            scope: Scope::Unchanged,
            confidentiality_impact: Impact::High,
            integrity_impact: Impact::None,
            availability_impact: Impact::None,
        };
        CvssCalculator::calculate(metrics)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone)]
    struct CapturedOutput(Arc<Mutex<Vec<u8>>>);

    struct CapturedOutputWriter(Arc<Mutex<Vec<u8>>>);

    impl<'a> MakeWriter<'a> for CapturedOutput {
        type Writer = CapturedOutputWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CapturedOutputWriter(self.0.clone())
        }
    }

    impl Write for CapturedOutputWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn test_cvss_severity_from_score() {
        assert_eq!(CvssSeverity::from_score(0.0), CvssSeverity::None);
        assert_eq!(CvssSeverity::from_score(3.9), CvssSeverity::Low);
        assert_eq!(CvssSeverity::from_score(5.0), CvssSeverity::Medium);
        assert_eq!(CvssSeverity::from_score(7.5), CvssSeverity::High);
        assert_eq!(CvssSeverity::from_score(9.5), CvssSeverity::Critical);
    }

    #[test]
    fn test_heartbleed_cvss() {
        let score = TlsVulnerabilityCvss::heartbleed();
        assert!(score.base_score >= 7.0); // Should be High or Critical
        assert!(score.vector_string.contains("CVSS:3.1"));
        assert!(score.vector_string.contains("AV:N")); // Network vector
        assert!(score.vector_string.contains("C:H")); // High confidentiality impact
    }

    #[test]
    fn test_cvss_vector_string() {
        let metrics = BaseMetrics {
            attack_vector: AttackVector::Network,
            attack_complexity: AttackComplexity::Low,
            privileges_required: PrivilegesRequired::None,
            user_interaction: UserInteraction::None,
            scope: Scope::Unchanged,
            confidentiality_impact: Impact::High,
            integrity_impact: Impact::High,
            availability_impact: Impact::High,
        };

        let vector = CvssCalculator::generate_vector_string(&metrics);
        assert_eq!(vector, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
    }

    #[test]
    fn test_cvss_base_score_calculation() {
        // Maximum score (10.0)
        let metrics = BaseMetrics {
            attack_vector: AttackVector::Network,
            attack_complexity: AttackComplexity::Low,
            privileges_required: PrivilegesRequired::None,
            user_interaction: UserInteraction::None,
            scope: Scope::Changed,
            confidentiality_impact: Impact::High,
            integrity_impact: Impact::High,
            availability_impact: Impact::High,
        };

        let score = CvssCalculator::calculate_base_score(&metrics);
        assert!(score >= 9.0); // Should be Critical

        // Zero score (no impact)
        let metrics_zero = BaseMetrics {
            attack_vector: AttackVector::Network,
            attack_complexity: AttackComplexity::Low,
            privileges_required: PrivilegesRequired::None,
            user_interaction: UserInteraction::None,
            scope: Scope::Unchanged,
            confidentiality_impact: Impact::None,
            integrity_impact: Impact::None,
            availability_impact: Impact::None,
        };

        let score_zero = CvssCalculator::calculate_base_score(&metrics_zero);
        assert_eq!(score_zero, 0.0);
    }

    #[test]
    fn test_cvss_metric_scores_and_labels() {
        assert_eq!(AttackVector::Adjacent.score(), 0.62);
        assert_eq!(AttackVector::Adjacent.as_str(), "A");
        assert_eq!(AttackComplexity::High.score(), 0.44);
        assert_eq!(AttackComplexity::High.as_str(), "H");
        assert_eq!(UserInteraction::Required.score(), 0.62);
        assert_eq!(UserInteraction::Required.as_str(), "R");
        assert_eq!(Impact::Low.score(), 0.22);
        assert_eq!(Impact::Low.as_str(), "L");
    }

    #[test]
    fn test_all_cvss_metric_variants_have_expected_scores_and_labels() {
        for (metric, score, label) in [
            (AttackVector::Network, 0.85, "N"),
            (AttackVector::Adjacent, 0.62, "A"),
            (AttackVector::Local, 0.55, "L"),
            (AttackVector::Physical, 0.2, "P"),
        ] {
            assert_eq!(metric.score(), score);
            assert_eq!(metric.as_str(), label);
        }
        assert_eq!(AttackComplexity::Low.score(), 0.77);
        assert_eq!(AttackComplexity::Low.as_str(), "L");
        assert_eq!(PrivilegesRequired::None.score(false), 0.85);
        assert_eq!(PrivilegesRequired::None.as_str(), "N");
        assert_eq!(PrivilegesRequired::High.as_str(), "H");
        assert_eq!(UserInteraction::None.score(), 0.85);
        assert_eq!(UserInteraction::None.as_str(), "N");
        assert_eq!(Scope::Unchanged.as_str(), "U");
        assert_eq!(Impact::None.score(), 0.0);
        assert_eq!(Impact::None.as_str(), "N");
        assert_eq!(Impact::High.score(), 0.56);
        assert_eq!(Impact::High.as_str(), "H");
        assert_eq!(CvssSeverity::from_score(-0.1), CvssSeverity::None);
        assert_eq!(CvssSeverity::from_score(3.9), CvssSeverity::Low);
        assert_eq!(CvssSeverity::from_score(6.9), CvssSeverity::Medium);
        assert_eq!(CvssSeverity::from_score(8.9), CvssSeverity::High);
        assert_eq!(CvssSeverity::from_score(9.0), CvssSeverity::Critical);
    }

    #[test]
    fn test_predefined_tls_vulnerability_scores_are_well_formed() {
        for score in [
            TlsVulnerabilityCvss::poodle(),
            TlsVulnerabilityCvss::beast(),
            TlsVulnerabilityCvss::robot(),
            TlsVulnerabilityCvss::drown(),
            TlsVulnerabilityCvss::freak(),
            TlsVulnerabilityCvss::logjam(),
        ] {
            assert!((0.0..=10.0).contains(&score.base_score));
            assert!(score.vector_string.starts_with("CVSS:3.1/"));
            assert_eq!(score.temporal_score, None);
            assert_eq!(score.environmental_score, None);
        }
    }

    #[test]
    fn test_privileges_required_scores_with_scope() {
        assert_eq!(PrivilegesRequired::Low.score(false), 0.62);
        assert_eq!(PrivilegesRequired::Low.score(true), 0.68);
        assert_eq!(PrivilegesRequired::High.score(false), 0.27);
        assert_eq!(PrivilegesRequired::High.score(true), 0.50);
    }

    #[test]
    fn test_scope_and_severity_helpers() {
        assert!(Scope::Changed.is_changed());
        assert!(!Scope::Unchanged.is_changed());
        assert_eq!(CvssSeverity::High.as_str(), "High");
        assert_eq!(CvssSeverity::Medium.as_str(), "Medium");
        assert_eq!(CvssSeverity::None.as_str(), "None");
        assert_eq!(CvssSeverity::Low.as_str(), "Low");
        assert_eq!(PrivilegesRequired::Low.as_str(), "L");
        assert_eq!(Scope::Changed.as_str(), "C");
    }

    #[test]
    fn negative_cvss_scores_are_classified_as_none() {
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::WARN)
            .with_writer(output.clone())
            .finish();

        let severity =
            tracing::subscriber::with_default(subscriber, || CvssSeverity::from_score(-0.1));

        assert_eq!(severity, CvssSeverity::None);
        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(event["level"], "WARN");
        assert_eq!(event["fields"]["event_name"], "rating.cvss.score.invalid");
        assert_eq!(event["fields"]["score"], -0.1);
        assert_eq!(event["fields"]["fallback"], "none");
    }

    #[test]
    fn test_cvss_severity_boundary_medium() {
        assert_eq!(CvssSeverity::from_score(4.0), CvssSeverity::Medium);
    }

    #[test]
    fn test_roundup_absorbs_floating_point_overshoot() {
        // A true tenth computed with tiny FP overshoot must stay on that tenth,
        // not bump to the next one (the failure mode of a naive ceil).
        assert_eq!(roundup_one_decimal(6.0 + 1e-13), 6.0);
        assert_eq!(roundup_one_decimal(7.0 + 2e-13), 7.0);
    }

    #[test]
    fn test_roundup_still_rounds_up_genuine_fractions() {
        assert_eq!(roundup_one_decimal(4.02), 4.1);
        assert_eq!(roundup_one_decimal(4.0), 4.0);
        assert_eq!(roundup_one_decimal(10.0), 10.0);
        assert_eq!(roundup_one_decimal(0.0), 0.0);
    }
}
