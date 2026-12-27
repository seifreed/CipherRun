//! Vulnerability result aggregation utilities

use super::VulnerabilityResult;

/// The `; `-separated verdicts of `details`. A `;` inside parentheses or
/// brackets belongs to one verdict's evidence ("(TLS 1.2 AES-CBC/SHA-1
/// bad_record_mac; TLS 1.2 AES-CBC/SHA-256 bad_record_mac)"), so it does not
/// split: labelling its halves with the backend broke the parenthesis.
fn detail_segments(details: &str) -> Vec<String> {
    let mut depth = 0usize;
    details
        .split(|c: char| {
            match c {
                '(' | '[' => depth += 1,
                ')' | ']' => depth = depth.saturating_sub(1),
                _ => {}
            }
            c == ';' && depth == 0
        })
        .map(str::trim)
        .filter(|segment| !segment.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn merge_unique_details(existing: &mut String, new: &str) {
    let mut merged = detail_segments(existing);

    for segment in detail_segments(new) {
        if !merged.iter().any(|current| current == &segment) {
            merged.push(segment);
        }
    }

    *existing = merged.join("; ");
}

/// The vulnerability types whose details differ between `backends` (each
/// backend's results: an address of one host, an MX host of one domain).
pub fn types_with_differing_details<'a>(
    backends: impl IntoIterator<Item = &'a [VulnerabilityResult]>,
) -> Vec<super::VulnerabilityType> {
    let mut first: Vec<(super::VulnerabilityType, &str)> = Vec::new();
    let mut differing = Vec::new();
    for result in backends.into_iter().flatten() {
        match first.iter().find(|(kind, _)| *kind == result.vuln_type) {
            None => first.push((result.vuln_type, &result.details)),
            Some((_, details)) if *details != result.details => {
                if !differing.contains(&result.vuln_type) {
                    differing.push(result.vuln_type);
                }
            }
            Some(_) => {}
        }
    }
    differing
}

/// Each backend's results (`backends`: its results and, when its
/// vulnerability phase could not complete, why), with a not-executed result
/// for every check another backend reported that it has none of: a backend
/// that never ran a check does not leave another backend's negative
/// verdict conclusive.
pub fn with_unrun_checks(
    backends: &[(&[VulnerabilityResult], Option<&str>)],
) -> Vec<Vec<VulnerabilityResult>> {
    let mut checks: Vec<super::VulnerabilityType> = Vec::new();
    for result in backends.iter().flat_map(|(results, _)| results.iter()) {
        if !checks.contains(&result.vuln_type) {
            checks.push(result.vuln_type);
        }
    }
    backends
        .iter()
        .map(|(results, phase_failure)| {
            let mut results = results.to_vec();
            if let Some(error) = phase_failure {
                let reason = if error.starts_with("Not run: ") {
                    (*error).to_string()
                } else {
                    format!("Not run: {error}")
                };
                for check in &checks {
                    if !results.iter().any(|result| result.vuln_type == *check) {
                        results.push(VulnerabilityResult::not_executed(*check, &reason));
                    }
                }
            }
            results
        })
        .collect()
}

/// `result` as merged from `backend`: when backends disagree about its type
/// (`differing`, see [`types_with_differing_details`]) each of its details
/// segments names the backend, so merged details say which backend each
/// verdict came from.
pub fn labeled_by_backend(
    result: &VulnerabilityResult,
    backend: &str,
    differing: &[super::VulnerabilityType],
) -> VulnerabilityResult {
    let mut result = result.clone();
    if differing.contains(&result.vuln_type) {
        result.details = detail_segments(&result.details)
            .iter()
            .map(|segment| format!("{backend}: {segment}"))
            .collect::<Vec<_>>()
            .join("; ");
    }
    result
}

/// Merges a new vulnerability result into an existing one.
///
/// The results come from different backends (addresses of one host, MX
/// hosts of one domain), and a client can land on any of them, so the worst
/// one wins: confirmed vulnerable, then potential exposure (vulnerable and
/// inconclusive: the prerequisites were observed), then inconclusive, then
/// not vulnerable.
///
/// Merge rules:
/// - If new is vulnerable (confirmed or potential) and existing is not: replace existing entirely
/// - If both are vulnerable: take worse severity and merge details
/// - If one is confirmed vulnerable and the other is a potential exposure: confirmed result wins
/// - If neither is vulnerable: inconclusive wins and details are merged
/// - If new is not vulnerable and existing is: keep existing
/// - If either result came from a scan with errors, mark as inconclusive
pub fn merge_vulnerability_result(existing: &mut VulnerabilityResult, new: &VulnerabilityResult) {
    // Case 1: New result is vulnerable, existing is not. A potential exposure
    // on one backend is not cancelled by a confirmed negative on another.
    if new.vulnerable && !existing.vulnerable {
        *existing = new.clone();
        return;
    }

    // Case 2: Both are vulnerable - merge details and take worse severity
    if new.vulnerable && existing.vulnerable {
        if !new.inconclusive && existing.inconclusive {
            // New is confirmed, existing was inconclusive: use new's severity since the
            // existing severity was never actually proven — keeping it would inflate confidence.
            existing.severity = new.severity;
            existing.inconclusive = false;
        } else {
            // Both confirmed, or existing confirmed: take the worse (higher) severity.
            if new.severity > existing.severity {
                existing.severity = new.severity;
            }
            // Both inconclusive: stay inconclusive (no change needed).
        }
        merge_unique_details(&mut existing.details, &new.details);
        return;
    }

    // Case 3: Neither is vulnerable — preserve inconclusive state and merge
    // diagnostic details across IPs. V10 fix: previously we only merged
    // details when `new.inconclusive` flipped the existing state; two
    // confirmed-not-vulnerable results from different IPs would silently
    // discard one of the two explanations.
    if !new.vulnerable && !existing.vulnerable {
        if new.inconclusive && !existing.inconclusive {
            existing.inconclusive = true;
        }
        // Not executed only when no backend ran the test: one that did
        // leaves the merged result inconclusive (the other backend is not
        // known) or settled.
        existing.not_executed &= new.not_executed;
        merge_unique_details(&mut existing.details, &new.details);
        // Note: We rely on the `inconclusive` boolean flag, not string content.
        // String checks like `details.contains("Inconclusive")` are unreliable
        // and were removed to avoid confusion between status and message content.
    }

    // Case 4: New is not vulnerable but existing is: keep the existing
    // positive, confirmed or potential (symmetric with Case 1).
}

/// Merges a vulnerability result from a scan that encountered an error.
///
/// This function is used when a vulnerability result comes from a scan that
/// partially completed before encountering an error. The result may be incomplete
/// or missing some checks, so we mark it as inconclusive to indicate uncertainty.
///
/// The merge follows the same rules as `merge_vulnerability_result`, but also
/// adds a note about the error to the details and marks the result as inconclusive.
pub fn merge_vulnerability_result_with_error(
    existing: &mut VulnerabilityResult,
    new: &VulnerabilityResult,
    _error_msg: &str,
) {
    // When merging results from an error-prone scan, we should mark as inconclusive
    // to indicate the data may be incomplete
    let mut new_with_warning = new.clone();
    new_with_warning.inconclusive = true;

    // If this is the first result for this vulnerability type, note the error context
    if !new_with_warning.details.contains("partial scan") {
        new_with_warning.details = format!(
            "{} (from partial scan - some checks may be incomplete)",
            new_with_warning.details
        );
    }

    // Use standard merge logic with the marked result
    merge_vulnerability_result(existing, &new_with_warning);
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::vulnerabilities::{FindingStatus, Severity, VulnerabilityType};

    fn make_result(vulnerable: bool, severity: Severity, details: &str) -> VulnerabilityResult {
        VulnerabilityResult {
            vuln_type: VulnerabilityType::Heartbleed,
            vulnerable,
            not_executed: false,
            inconclusive: details.contains("Inconclusive"),
            details: details.to_string(),
            cve: None,
            cwe: None,
            severity,
        }
    }

    /// A backend whose vulnerability phase stopped part-way keeps the
    /// verdicts it reached and gets a not-executed result, with the phase's
    /// reason, only for the checks another backend ran and it did not; a
    /// reason already saying "Not run: " is not prefixed twice, and a
    /// backend whose phase completed gets nothing added.
    #[test]
    fn a_partly_run_backend_keeps_its_verdicts_and_lists_only_the_missing_checks() {
        let verdict = |vuln_type| VulnerabilityResult {
            vuln_type,
            ..make_result(false, Severity::Info, "Not vulnerable")
        };
        let complete = [
            verdict(VulnerabilityType::Heartbleed),
            verdict(VulnerabilityType::POODLE),
        ];
        let partial = [verdict(VulnerabilityType::Heartbleed)];
        let gone = "Not run: the target stopped answering during the scan";
        let backends = with_unrun_checks(&[
            (&complete[..], None),
            (&partial[..], Some(gone)),
            (&[][..], Some("connection refused")),
        ]);
        let summary = |results: &[VulnerabilityResult]| {
            results
                .iter()
                .map(|result| {
                    (
                        result.vuln_type,
                        result.not_executed,
                        result.details.clone(),
                    )
                })
                .collect::<Vec<_>>()
        };
        let ran = |vuln_type| (vuln_type, false, "Not vulnerable".to_string());
        let not_run = |vuln_type, reason: &str| (vuln_type, true, reason.to_string());
        assert_eq!(
            summary(&backends[0]),
            [
                ran(VulnerabilityType::Heartbleed),
                ran(VulnerabilityType::POODLE)
            ]
        );
        assert_eq!(
            summary(&backends[1]),
            [
                ran(VulnerabilityType::Heartbleed),
                not_run(VulnerabilityType::POODLE, gone),
            ]
        );
        let refused = "Not run: connection refused";
        assert_eq!(
            summary(&backends[2]),
            [
                not_run(VulnerabilityType::Heartbleed, refused),
                not_run(VulnerabilityType::POODLE, refused),
            ]
        );
    }

    #[test]
    fn a_test_is_not_executed_only_when_no_backend_ran_it() {
        let not_run =
            || VulnerabilityResult::not_executed(VulnerabilityType::Heartbleed, "Not run");
        let mut merged = not_run();
        merge_vulnerability_result(&mut merged, &not_run());
        assert_eq!(merged.status(), FindingStatus::NotExecuted);

        // A backend that ran it settles nothing for the one that did not.
        for (first, second) in [
            (
                not_run(),
                make_result(false, Severity::Info, "Not vulnerable"),
            ),
            (
                make_result(false, Severity::Info, "Not vulnerable"),
                not_run(),
            ),
        ] {
            let mut merged = first;
            merge_vulnerability_result(&mut merged, &second);
            assert_eq!(merged.status(), FindingStatus::Inconclusive, "{merged:?}");
        }
        let mut merged = not_run();
        merge_vulnerability_result(
            &mut merged,
            &make_result(true, Severity::High, "Vulnerable"),
        );
        assert_eq!(merged.status(), FindingStatus::ConfirmedVulnerable);
    }

    #[test]
    fn backends_that_disagree_name_themselves_in_each_detail_segment() {
        let same = make_result(false, Severity::Info, "Not vulnerable");
        let lost = make_result(false, Severity::Info, "Inconclusive - Not run; retried");
        let mut other = make_result(false, Severity::Info, "Not vulnerable");
        other.vuln_type = VulnerabilityType::CRIME;
        let first = [same.clone(), other.clone()];
        let second = [lost.clone(), other.clone()];
        let third = [lost.clone()];

        let differing =
            types_with_differing_details([first.as_slice(), second.as_slice(), third.as_slice()]);
        assert_eq!(differing, [VulnerabilityType::Heartbleed]);

        let labeled = labeled_by_backend(&lost, "192.0.2.1", &differing);
        assert_eq!(
            labeled.details,
            "192.0.2.1: Inconclusive - Not run; 192.0.2.1: retried"
        );
        assert_eq!(
            labeled_by_backend(&other, "192.0.2.1", &differing).details,
            "Not vulnerable"
        );

        // Regression: a `;` inside a verdict's evidence split it, so the
        // label landed inside the parenthesis ("(TLS 1.2 AES-CBC/SHA-1
        // bad_record_mac; 192.0.2.1: TLS 1.2 AES-CBC/SHA-256 ...)").
        let evidence = make_result(
            false,
            Severity::Info,
            "Not vulnerable (SHA-1 bad_record_mac; SHA-256 bad_record_mac) [a; b]; per family: ok",
        );
        assert_eq!(
            labeled_by_backend(&evidence, "192.0.2.1", &differing).details,
            "192.0.2.1: Not vulnerable (SHA-1 bad_record_mac; SHA-256 bad_record_mac) [a; b]; 192.0.2.1: per family: ok"
        );
        // An unbalanced closing bracket does not stop later splits.
        let stray = make_result(false, Severity::Info, "Not vulnerable) x; y");
        assert_eq!(
            labeled_by_backend(&stray, "192.0.2.1", &differing).details,
            "192.0.2.1: Not vulnerable) x; 192.0.2.1: y"
        );
    }

    #[test]
    fn test_merge_new_vulnerable_replaces_existing() {
        let mut existing = make_result(false, Severity::Info, "Not vulnerable");
        let new = make_result(true, Severity::High, "Vulnerable!");

        merge_vulnerability_result(&mut existing, &new);

        assert!(existing.vulnerable);
        assert_eq!(existing.severity, Severity::High);
        assert_eq!(existing.details, "Vulnerable!");
    }

    #[test]
    fn test_merge_both_vulnerable_takes_worse_severity() {
        let mut existing = make_result(true, Severity::Medium, "Medium issue");
        let new = make_result(true, Severity::High, "High issue");

        merge_vulnerability_result(&mut existing, &new);

        assert!(existing.vulnerable);
        assert_eq!(existing.severity, Severity::High);
        assert!(existing.details.contains("Medium issue"));
        assert!(existing.details.contains("High issue"));
    }

    #[test]
    fn test_merge_neither_vulnerable_preserves_inconclusive() {
        let mut existing = make_result(false, Severity::Info, "Not vulnerable");
        let new = make_result(false, Severity::Info, "Inconclusive - test timed out");

        merge_vulnerability_result(&mut existing, &new);

        assert!(!existing.vulnerable);
        assert!(existing.inconclusive);
        assert!(existing.details.contains("Inconclusive"));
    }

    #[test]
    fn test_merge_keeps_existing_when_new_not_vulnerable() {
        let mut existing = make_result(true, Severity::High, "Vulnerable!");
        let new = make_result(false, Severity::Info, "Not vulnerable");

        merge_vulnerability_result(&mut existing, &new);

        assert!(existing.vulnerable);
        assert_eq!(existing.severity, Severity::High);
        assert_eq!(existing.details, "Vulnerable!");
    }

    fn vulnerable_result(
        severity: Severity,
        inconclusive: bool,
        details: &str,
    ) -> VulnerabilityResult {
        VulnerabilityResult {
            vuln_type: VulnerabilityType::Heartbleed,
            vulnerable: true,
            not_executed: false,
            inconclusive,
            details: details.to_string(),
            cve: None,
            cwe: None,
            severity,
        }
    }

    #[test]
    fn test_merge_potential_exposure_survives_confirmed_negative() {
        // existing=potential exposure (CBC offered: Lucky13; 0-RTT accepted)
        // on one backend, new=confirmed-not-vulnerable on another. A client
        // landing on the first backend is exposed, so the potential exposure
        // stays.
        let mut existing = vulnerable_result(Severity::Medium, true, "Possibly vulnerable");
        let new = make_result(false, Severity::Info, "Not vulnerable");

        merge_vulnerability_result(&mut existing, &new);

        assert!(existing.vulnerable);
        assert!(existing.inconclusive);
        assert_eq!(existing.details, "Possibly vulnerable");
    }

    #[test]
    fn test_merge_inconclusive_positive_and_confirmed_negative_is_order_independent() {
        // The verdict for one inconclusive-positive backend and one
        // confirmed-negative backend must not depend on merge order.
        let inconclusive_pos = vulnerable_result(Severity::Medium, true, "Possibly vulnerable");
        let confirmed_neg = make_result(false, Severity::Info, "Not vulnerable");

        let mut pos_first = inconclusive_pos.clone();
        merge_vulnerability_result(&mut pos_first, &confirmed_neg);

        let mut neg_first = confirmed_neg.clone();
        merge_vulnerability_result(&mut neg_first, &inconclusive_pos);

        assert_eq!(pos_first.vulnerable, neg_first.vulnerable);
        assert_eq!(pos_first.inconclusive, neg_first.inconclusive);
        assert!(pos_first.vulnerable, "potential exposure wins both orders");
        assert!(pos_first.inconclusive);
    }

    #[test]
    fn test_merge_confirmed_positive_survives_confirmed_negative_both_orders() {
        // A confirmed positive is a real exposure on one backend and must
        // survive a confirmed negative regardless of order.
        let confirmed_pos = make_result(true, Severity::High, "Vulnerable!");
        let confirmed_neg = make_result(false, Severity::Info, "Not vulnerable");

        let mut pos_first = confirmed_pos.clone();
        merge_vulnerability_result(&mut pos_first, &confirmed_neg);

        let mut neg_first = confirmed_neg.clone();
        merge_vulnerability_result(&mut neg_first, &confirmed_pos);

        assert!(pos_first.vulnerable);
        assert!(neg_first.vulnerable);
        assert_eq!(pos_first.severity, neg_first.severity);
    }

    #[test]
    fn test_merge_does_not_duplicate_details() {
        let mut existing = make_result(true, Severity::High, "Same detail");
        let new = make_result(true, Severity::High, "Same detail");

        merge_vulnerability_result(&mut existing, &new);
        assert_eq!(existing.details, "Same detail");
    }

    #[test]
    fn test_merge_both_vulnerable_preserves_substring_details() {
        let mut existing = make_result(true, Severity::High, "TLS 1.2 support");
        let new = make_result(true, Severity::High, "TLS 1.2");

        merge_vulnerability_result(&mut existing, &new);

        assert_eq!(existing.details, "TLS 1.2 support; TLS 1.2");
    }

    #[test]
    fn test_merge_neither_vulnerable_merges_unique_details() {
        // V10 fix: two distinct not-vulnerable results from different IPs now
        // both contribute to the final details. Prior behavior silently dropped
        // one explanation, losing diagnostic value for multi-IP scans.
        let mut existing = make_result(false, Severity::Info, "Not vulnerable");
        let new = make_result(false, Severity::Info, "No issues detected");

        merge_vulnerability_result(&mut existing, &new);
        assert!(existing.details.contains("Not vulnerable"));
        assert!(existing.details.contains("No issues detected"));
    }

    #[test]
    fn test_merge_neither_vulnerable_dedupes_identical_details() {
        // Idempotence: merging the same not-vulnerable detail twice should
        // not duplicate the segment.
        let mut existing = make_result(false, Severity::Info, "Not vulnerable");
        let new = make_result(false, Severity::Info, "Not vulnerable");

        merge_vulnerability_result(&mut existing, &new);
        assert_eq!(existing.details, "Not vulnerable");
    }

    #[test]
    fn test_merge_both_vulnerable_preserves_inconclusive() {
        // When merging two vulnerable results, if one is inconclusive,
        // the result should remain inconclusive to indicate uncertainty
        let mut existing = vulnerable_result(
            Severity::Medium,
            true,
            "Possibly vulnerable - timing test inconclusive",
        );
        let new = vulnerable_result(
            Severity::High,
            false,
            "Vulnerability confirmed via direct test",
        );

        merge_vulnerability_result(&mut existing, &new);

        assert!(existing.vulnerable);
        // When we have a confirmed result (inconclusive=false), it should override
        // the inconclusive status - confirmed findings take precedence
        assert!(
            !existing.inconclusive,
            "Confirmed result should override inconclusive status"
        );
        assert!(existing.details.contains("timing test inconclusive"));
        assert!(existing.details.contains("Vulnerability confirmed"));
    }

    #[test]
    fn test_merge_confirmed_overrides_inconclusive() {
        // Test that a confirmed vulnerable result overrides an inconclusive one
        let mut existing =
            vulnerable_result(Severity::Medium, true, "Timing test was inconclusive");
        let new = vulnerable_result(Severity::High, false, "Confirmed vulnerability");

        merge_vulnerability_result(&mut existing, &new);

        assert!(existing.vulnerable);
        // Confirmed result should clear inconclusive status
        assert!(
            !existing.inconclusive,
            "Confirmed vulnerable should clear inconclusive"
        );
        assert_eq!(existing.severity, Severity::High);
    }

    #[test]
    fn test_merge_confirmed_lower_severity_replaces_inconclusive_higher() {
        // existing=inconclusive+High, new=confirmed+Medium
        // The confirmed Medium should win: keeping High would misrepresent confidence.
        let mut existing =
            vulnerable_result(Severity::High, true, "Timing inconclusive - possibly High");
        let new = vulnerable_result(Severity::Medium, false, "Confirmed Medium");

        merge_vulnerability_result(&mut existing, &new);

        assert!(existing.vulnerable);
        assert!(
            !existing.inconclusive,
            "Confirmed new should clear inconclusive"
        );
        assert_eq!(
            existing.severity,
            Severity::Medium,
            "Confirmed Medium should replace unproven High"
        );
    }

    #[test]
    fn test_merge_both_inconclusive_stays_inconclusive() {
        // When both results are inconclusive, preserve the status
        let mut existing = vulnerable_result(Severity::Medium, true, "First test inconclusive");
        let new = vulnerable_result(Severity::Medium, true, "Second test also inconclusive");

        merge_vulnerability_result(&mut existing, &new);

        assert!(existing.vulnerable);
        // Both inconclusive = stay inconclusive
        assert!(
            existing.inconclusive,
            "Should stay inconclusive when both are inconclusive"
        );
    }

    #[test]
    fn error_merge_marks_partial_result_inconclusive_and_adds_context() {
        let mut existing = make_result(false, Severity::Info, "Not vulnerable");
        let new = make_result(false, Severity::Info, "No issue observed");

        merge_vulnerability_result_with_error(&mut existing, &new, "connection failed");

        assert!(existing.inconclusive);
        assert!(existing.details.contains("Not vulnerable"));
        assert!(existing.details.contains("No issue observed"));
        assert!(existing.details.contains("from partial scan"));
    }

    #[test]
    fn error_merge_does_not_duplicate_existing_partial_scan_context() {
        let mut existing = make_result(false, Severity::Info, "Not vulnerable");
        let new = make_result(false, Severity::Info, "partial scan already noted");

        merge_vulnerability_result_with_error(&mut existing, &new, "connection failed");

        assert_eq!(existing.details.matches("partial scan").count(), 1);
    }
}
