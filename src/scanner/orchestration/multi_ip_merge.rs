//! Worst-case merges of advanced sections that backends of one target may
//! report differently. Dropping such a section on disagreement hid the weaker
//! backend; the merged section instead shows what a client can run into on
//! some backend, and the inconsistency list names which one.

use crate::client_sim::simulator::ClientSimulationResult;
use crate::fingerprint::{CdnDetection, LoadBalancerInfo};
use crate::http::headers::{HeaderIssue, IssueSeverity, IssueType};
use crate::protocols::alpn::{AlpnReport, AlpnResult};
use crate::protocols::client_cas::{ClientAuthMode, ClientCA, ClientCAsResult};
use crate::protocols::intolerance::IntoleranceTestResult;
use crate::protocols::signatures::{SignatureAlgorithm, SignatureEnumerationResult};
use crate::scanner::HttpResults;
use crate::scanner::inconsistency::SingleIpScanResult;
use std::collections::HashMap;
use std::net::IpAddr;

/// Backends that report `section`, ordered by address, plus the addresses of
/// those that do not.
fn present<'a, T>(
    results: &[&'a SingleIpScanResult],
    section: impl Fn(&'a SingleIpScanResult) -> Option<&'a T>,
) -> (Vec<(IpAddr, &'a T)>, Vec<IpAddr>) {
    let mut by_ip = results.to_vec();
    by_ip.sort_by_key(|result| result.ip);
    let mut found = Vec::new();
    let mut missing = Vec::new();
    for result in by_ip {
        match section(result) {
            Some(value) => found.push((result.ip, value)),
            None => missing.push(result.ip),
        }
    }
    (found, missing)
}

fn push_unique(values: &mut Vec<String>, value: String) {
    if !values.contains(&value) {
        values.push(value);
    }
}

/// Rank of a simulated client's outcome: lower is worse. A handshake the
/// backend negotiated but will not finish without a client certificate is
/// worse than one it completes, so a backend requiring client certificates
/// is not hidden by one that does not.
fn simulation_rank(sim: &ClientSimulationResult) -> (u8, Option<crate::protocols::Protocol>) {
    let outcome = match (sim.success, sim.inconclusive) {
        (true, _) if sim.client_certificate_required => 2,
        (true, _) => 3,
        (false, true) => 1,
        (false, false) => 0,
    };
    (outcome, sim.protocol)
}

/// Client simulations merged per client: the worst outcome any backend gave
/// (a client failing on one backend fails), ties going to the lowest address.
/// A failure that not every backend shares names the backend in `error`.
pub(super) fn worst_client_simulations(
    results: &[&SingleIpScanResult],
) -> Option<Vec<ClientSimulationResult>> {
    let (found, _) = present(results, |r| r.scan_result.client_simulations());
    if found.is_empty() {
        return None;
    }
    let mut order: Vec<&str> = Vec::new();
    let mut by_client: HashMap<&str, Vec<(IpAddr, &ClientSimulationResult)>> = HashMap::new();
    for (ip, sims) in &found {
        for sim in sims.iter() {
            let entry = by_client.entry(sim.client_id.as_str()).or_default();
            if entry.is_empty() {
                order.push(sim.client_id.as_str());
            }
            entry.push((*ip, sim));
        }
    }
    let merged = order
        .into_iter()
        .map(|client| {
            let candidates = &by_client[client];
            let (ip, worst) = candidates
                .iter()
                .min_by_key(|(_, sim)| simulation_rank(sim))
                .expect("every listed client has a result");
            let mut worst = (*worst).clone();
            let shared = candidates
                .iter()
                .all(|(_, sim)| simulation_rank(sim) == simulation_rank(&worst));
            if !worst.success && !shared {
                let reason = worst.error.as_deref().unwrap_or("handshake failed");
                worst.error = Some(format!("{ip}: {reason}"));
            }
            worst
        })
        .collect();
    Some(merged)
}

/// Intolerance merged per check: intolerant on any backend is intolerant.
/// Details on which backends disagree are kept per address, and a backend
/// that did not report the section makes the merged result inconclusive.
pub(super) fn worst_intolerance(results: &[&SingleIpScanResult]) -> Option<IntoleranceTestResult> {
    let (found, missing) = present(results, |r| r.scan_result.intolerance());
    if found.is_empty() {
        return None;
    }
    let mut merged = IntoleranceTestResult {
        inconclusive: !missing.is_empty(),
        ..IntoleranceTestResult::default()
    };
    for (_, result) in &found {
        merged.extension_intolerance |= result.extension_intolerance;
        merged.version_intolerance |= result.version_intolerance;
        merged.long_handshake_intolerance |= result.long_handshake_intolerance;
        merged.incorrect_sni_alerts |= result.incorrect_sni_alerts;
        merged.uses_common_dh_primes |= result.uses_common_dh_primes;
        merged.inconclusive |= result.inconclusive;
        for check in &result.inconclusive_checks {
            push_unique(&mut merged.inconclusive_checks, check.clone());
        }
    }
    for ip in &missing {
        push_unique(
            &mut merged.inconclusive_checks,
            format!("not measured on {ip}"),
        );
    }
    for (ip, result) in &found {
        for (key, value) in &result.details {
            let shared = found
                .iter()
                .all(|(_, other)| other.details.get(key) == Some(value));
            let key = if shared {
                key.clone()
            } else {
                format!("{key} ({ip})")
            };
            merged.details.insert(key, value.clone());
        }
    }
    Some(merged)
}

fn alpn_protocols(report: &AlpnReport) -> &[String] {
    if report.alpn_enabled {
        &report.alpn_result.supported_protocols
    } else {
        &[]
    }
}

/// ALPN merged conservatively: protocols and HTTP/2 or HTTP/3 support only
/// when every backend offers them, SPDY when any does, and a note per
/// backend when they offer different protocols. A backend that did not
/// report the section makes the merged result inconclusive.
pub(super) fn worst_alpn(results: &[&SingleIpScanResult]) -> Option<AlpnReport> {
    let (found, missing) = present(results, |r| r.scan_result.alpn_result());
    let (_, first) = found.first()?;
    let in_all = |protocol: &String| {
        found
            .iter()
            .all(|(_, report)| alpn_protocols(report).contains(protocol))
    };
    let supported_protocols: Vec<String> = alpn_protocols(first)
        .iter()
        .filter(|protocol| in_all(protocol))
        .cloned()
        .collect();
    let negotiated_protocol = first.alpn_result.negotiated_protocol.clone().filter(|n| {
        found
            .iter()
            .all(|(_, report)| report.alpn_result.negotiated_protocol.as_ref() == Some(n))
    });
    let mut details = Vec::new();
    let mut recommendations = Vec::new();
    for (_, report) in &found {
        report
            .alpn_result
            .details
            .iter()
            .for_each(|detail| push_unique(&mut details, detail.clone()));
        report
            .recommendations
            .iter()
            .for_each(|item| push_unique(&mut recommendations, item.clone()));
    }
    let differ = found
        .iter()
        .any(|(_, report)| alpn_protocols(report).len() != supported_protocols.len());
    if differ {
        for (ip, report) in &found {
            let offered = alpn_protocols(report);
            let offered = if offered.is_empty() {
                "no ALPN protocol".to_string()
            } else {
                offered.join(", ")
            };
            details.push(format!("{ip}: {offered}"));
        }
    }
    let inconclusive = !missing.is_empty()
        || found
            .iter()
            .any(|(_, r)| r.inconclusive || r.alpn_result.inconclusive);
    for ip in &missing {
        details.push(format!("{ip}: ALPN not measured"));
    }
    let http3_supported = found.iter().all(|(_, r)| r.alpn_result.http3_supported);
    Some(AlpnReport {
        alpn_enabled: found.iter().all(|(_, r)| r.alpn_enabled),
        alpn_result: AlpnResult {
            supported_protocols,
            http2_supported: found.iter().all(|(_, r)| r.alpn_result.http2_supported),
            http3_supported,
            // HTTP/3 not confirmed on every address stays unknown when an
            // address could not tell.
            http3_inconclusive: !http3_supported
                && found.iter().any(|(_, r)| r.alpn_result.http3_inconclusive),
            negotiated_protocol,
            details,
            inconclusive: found.iter().any(|(_, r)| r.alpn_result.inconclusive),
        },
        spdy_supported: found.iter().any(|(_, r)| r.spdy_supported),
        recommendations,
        inconclusive,
    })
}

/// Signature schemes merged as a union: a scheme any backend accepts is
/// accepted, so one backend still taking SHA-1 or MD5 stays visible. A
/// backend that did not report the section makes the result inconclusive.
pub(super) fn union_signature_algorithms(
    results: &[&SingleIpScanResult],
) -> Option<SignatureEnumerationResult> {
    let (found, missing) = present(results, |r| r.scan_result.signature_algorithms());
    if found.is_empty() {
        return None;
    }
    let mut algorithms: Vec<SignatureAlgorithm> = Vec::new();
    for (_, result) in &found {
        for algorithm in &result.algorithms {
            match algorithms
                .iter_mut()
                .find(|known| known.iana_value == algorithm.iana_value)
            {
                Some(known) => known.supported |= algorithm.supported,
                None => algorithms.push(algorithm.clone()),
            }
        }
    }
    Some(SignatureEnumerationResult {
        algorithms,
        inconclusive: !missing.is_empty() || found.iter().any(|(_, r)| r.inconclusive),
    })
}

/// Client certificate CAs merged as a union (deduplicated by name): client
/// authentication counts as requested when any backend requests it, and its
/// mode is the strictest: `required` when any backend refuses a client
/// without a certificate, otherwise unknown when a backend's mode is,
/// otherwise the strictest known one. A backend that did not report the
/// section makes the result inconclusive.
pub(super) fn union_client_cas(results: &[&SingleIpScanResult]) -> Option<ClientCAsResult> {
    let (found, missing) = present(results, |r| r.scan_result.client_cas());
    if found.is_empty() {
        return None;
    }
    let mut cas: Vec<ClientCA> = Vec::new();
    for (_, result) in &found {
        for ca in &result.cas {
            if !cas
                .iter()
                .any(|known| known.distinguished_name == ca.distinguished_name)
            {
                cas.push(ca.clone());
            }
        }
    }
    let modes: Vec<_> = found.iter().map(|(_, r)| r.client_auth).collect();
    let client_auth = if modes.contains(&Some(ClientAuthMode::Required)) {
        Some(ClientAuthMode::Required)
    } else if missing.is_empty() {
        modes
            .into_iter()
            .collect::<Option<Vec<_>>>()
            .and_then(|modes| modes.into_iter().max())
    } else {
        None
    };
    Some(ClientCAsResult {
        cas,
        requires_client_auth: found.iter().any(|(_, r)| r.requires_client_auth),
        inconclusive: !missing.is_empty() || found.iter().any(|(_, r)| r.inconclusive),
        client_auth,
    })
}

/// Distinct values in address order, joined; `None` when there are none.
fn distinct_joined<'a>(values: impl Iterator<Item = Option<&'a String>>) -> Option<String> {
    let mut distinct: Vec<String> = Vec::new();
    values
        .flatten()
        .for_each(|value| push_unique(&mut distinct, value.clone()));
    (!distinct.is_empty()).then(|| distinct.join(", "))
}

/// Indicators of every backend; when backends disagree each one is prefixed
/// with the backend that reported it, so no address's evidence is lost.
fn indicators_by_ip(found: &[(IpAddr, &Vec<String>)]) -> Vec<String> {
    let shared = found
        .iter()
        .all(|(_, indicators)| *indicators == found[0].1);
    let mut merged = Vec::new();
    for (ip, indicators) in found {
        for indicator in indicators.iter() {
            let indicator = if shared {
                indicator.clone()
            } else {
                format!("{ip}: {indicator}")
            };
            push_unique(&mut merged, indicator);
        }
    }
    merged
}

/// CDN detection of every backend: a CDN when any backend sits behind one,
/// every provider named, the highest confidence and all evidence kept.
pub(super) fn merged_cdn_detection(results: &[&SingleIpScanResult]) -> Option<CdnDetection> {
    let (found, _) = present(results, |r| r.scan_result.cdn_detection());
    if found.is_empty() {
        return None;
    }
    let indicators: Vec<_> = found.iter().map(|(ip, d)| (*ip, &d.indicators)).collect();
    Some(CdnDetection {
        is_cdn: found.iter().any(|(_, d)| d.is_cdn),
        cdn_provider: distinct_joined(found.iter().map(|(_, d)| d.cdn_provider.as_ref())),
        confidence: found.iter().map(|(_, d)| d.confidence).fold(0.0, f32::max),
        indicators: indicators_by_ip(&indicators),
    })
}

/// Load balancer detection of every backend: detected (and sticky) when any
/// backend shows it, every type named and all evidence kept.
pub(super) fn merged_load_balancer(results: &[&SingleIpScanResult]) -> Option<LoadBalancerInfo> {
    let (found, _) = present(results, |r| r.scan_result.load_balancer_info());
    if found.is_empty() {
        return None;
    }
    let indicators: Vec<_> = found.iter().map(|(ip, d)| (*ip, &d.indicators)).collect();
    Some(LoadBalancerInfo {
        detected: found.iter().any(|(_, d)| d.detected),
        lb_type: distinct_joined(found.iter().map(|(_, d)| d.lb_type.as_ref())),
        sticky_sessions: found.iter().any(|(_, d)| d.sticky_sessions),
        indicators: indicators_by_ip(&indicators),
    })
}

/// HTTP security headers of every backend merged worst-case: the backend
/// with the lowest Observatory score supplies the score, grade, per-test
/// results, raw headers and redirect chain (ties go to the lowest address),
/// as Mozilla Observatory would grade the weakest response a client can get.
/// Issues of every backend are kept, prefixed with the backend when not all
/// share them, and HSTS comes from the backend with the shortest served
/// max-age (none beats any), the same policy the A+ bonus is graded on. A
/// backend whose headers were not collected is named in an issue and leaves
/// no fleet-wide HSTS policy.
pub(super) fn worst_http(results: &[&SingleIpScanResult]) -> Option<HttpResults> {
    let (found, missing) = present(results, |r| r.scan_result.http_headers());
    let (_, worst) = found.iter().min_by_key(|(_, headers)| headers.score)?;
    let mut merged = (*worst).clone();
    merged.issues = issues_by_ip(&found);
    for ip in &missing {
        merged.issues.push(HeaderIssue {
            header_name: "HTTP response".to_string(),
            severity: IssueSeverity::Info,
            issue_type: IssueType::Missing,
            description: format!("{ip}: HTTP headers not collected"),
            recommendation: "Rescan this address to grade its HTTP headers".to_string(),
            preload_status: None,
        });
    }
    let (_, shortest_hsts) = found
        .iter()
        .min_by_key(|(_, headers)| served_max_age(headers))?;
    // Like the rating, a backend without collected headers leaves no HSTS
    // policy the whole fleet is known to serve.
    merged.hsts_analysis = shortest_hsts
        .hsts_analysis
        .clone()
        .filter(|_| missing.is_empty());
    Some(HttpResults {
        http_headers: Some(merged),
    })
}

/// HSTS max-age a backend serves; `None` (sorting first) without HSTS.
fn served_max_age(headers: &crate::http::tester::HeaderAnalysisResult) -> Option<u64> {
    let hsts = headers.hsts_analysis.as_ref().filter(|hsts| hsts.enabled)?;
    hsts.max_age
}

fn same_issue(a: &HeaderIssue, b: &HeaderIssue) -> bool {
    a.header_name == b.header_name && a.issue_type == b.issue_type && a.description == b.description
}

/// Header issues of every backend in address order; an issue not every
/// backend reports is prefixed with the backend that reported it.
fn issues_by_ip(
    found: &[(IpAddr, &crate::http::tester::HeaderAnalysisResult)],
) -> Vec<HeaderIssue> {
    let mut merged: Vec<HeaderIssue> = Vec::new();
    for (ip, headers) in found {
        for issue in &headers.issues {
            let shared = found
                .iter()
                .all(|(_, other)| other.issues.iter().any(|o| same_issue(o, issue)));
            let mut issue = issue.clone();
            if !shared {
                issue.description = format!("{ip}: {}", issue.description);
            }
            if !merged.iter().any(|known| same_issue(known, &issue)) {
                merged.push(issue);
            }
        }
    }
    merged
}

#[cfg(test)]
#[path = "multi_ip_merge_tests.rs"]
mod tests;
