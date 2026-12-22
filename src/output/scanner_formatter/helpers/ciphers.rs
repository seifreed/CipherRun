use crate::ciphers::tester::CipherCounts;
use colored::Colorize;

pub(crate) fn display_cipher_strength_distribution(counts: &CipherCounts) {
    println!("  Strength Distribution:");

    if counts.null_ciphers > 0 {
        println!(
            "    NULL:    {} {}",
            counts.null_ciphers,
            "!! CRITICAL".red().bold()
        );
    }
    if counts.export_ciphers > 0 {
        println!("    EXPORT:  {} {}", counts.export_ciphers, "!! WEAK".red());
    }
    if counts.low_strength > 0 {
        println!("    LOW:     {} {}", counts.low_strength, "!".yellow());
    }
    if counts.medium_strength > 0 {
        println!("    MEDIUM:  {}", counts.medium_strength);
    }
    if counts.high_strength > 0 {
        println!("    HIGH:    {} {}", counts.high_strength, "Y".green());
    }
}

pub(crate) fn display_cipher_security_features(counts: &CipherCounts) {
    println!("\n  Security Features:");
    println!(
        "    Forward Secrecy: {}/{} ({}%)",
        counts.forward_secrecy,
        counts.total,
        cipher_feature_percentage(counts.forward_secrecy, counts.total)
    );
    println!(
        "    AEAD:            {}/{} ({}%)",
        counts.aead,
        counts.total,
        cipher_feature_percentage(counts.aead, counts.total)
    );
}

/// Terminal line for a protocol whose cipher probes all failed: its suites are
/// unknown, which "No ciphers supported" would misstate.
pub(crate) fn not_enumerated_line(failed_probes: usize) -> String {
    format!(
        "Not enumerated: {failed_probes} cipher probe(s) failed (connection errors or server rate limiting)"
    )
}

fn cipher_feature_percentage(feature_count: usize, total: usize) -> usize {
    if total == 0 {
        return 0;
    }

    let percentage = (feature_count as u128).saturating_mul(100) / total as u128;
    percentage.min(100) as usize
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cipher_strength_distribution_handles_empty_counts() {
        display_cipher_strength_distribution(&CipherCounts::default());
    }

    #[test]
    fn not_enumerated_line_reports_failed_probes_not_absent_suites() {
        let line = not_enumerated_line(7);
        assert!(line.starts_with("Not enumerated: 7 cipher probe(s) failed"));
        assert!(!line.contains("No ciphers supported"));
    }

    #[test]
    fn cipher_feature_percentage_handles_extreme_counts() {
        assert_eq!(cipher_feature_percentage(2, 5), 40);
        assert_eq!(cipher_feature_percentage(usize::MAX, usize::MAX), 100);
        assert_eq!(cipher_feature_percentage(1, 0), 0);
    }
}
