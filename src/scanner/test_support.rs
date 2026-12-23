use crate::ciphers::CipherSuite;
use crate::scanner::ScanResults;
use crate::scanner::aggregation::AggregatedScanResult;
use crate::scanner::inconsistency::SingleIpScanResult;
use std::collections::HashMap;
use std::net::IpAddr;

pub(crate) fn make_cipher(
    openssl_name: &str,
    bits: u16,
    key_exchange: &str,
    encryption: &str,
) -> CipherSuite {
    CipherSuite {
        hexcode: "0001".to_string(),
        openssl_name: openssl_name.to_string(),
        iana_name: openssl_name.to_string(),
        protocol: "TLSv1.2".to_string(),
        key_exchange: key_exchange.to_string(),
        authentication: "RSA".to_string(),
        encryption: encryption.to_string(),
        mac: "SHA256".to_string(),
        bits,
        export: false,
    }
}

pub(crate) fn successful_ip_scan(
    ip: IpAddr,
    scan_result: ScanResults,
    scan_duration_ms: u64,
) -> SingleIpScanResult {
    SingleIpScanResult {
        ip,
        scan_result,
        scan_duration_ms,
        error: None,
    }
}

pub(crate) fn empty_aggregated_result() -> AggregatedScanResult {
    AggregatedScanResult {
        protocols: Vec::new(),
        ciphers: HashMap::new(),
        grade: None,
        certificate_info: None,
        certificate_consistent: true,
        inconsistencies: Vec::new(),
        alpn_protocols: Vec::new(),
        session_resumption_caching: Some(false),
        session_resumption_tickets: Some(false),
    }
}

/// Aggregated multi-IP scan of `example.com:443` whose report counts
/// `failed_scans` addresses that could not be scanned.
pub(crate) fn multi_ip_scan_with_failures(failed_scans: usize) -> ScanResults {
    ScanResults {
        scan_metadata: crate::scanner::ScanMetadata {
            multi_ip_report: Some(crate::scanner::multi_ip::MultiIpScanReport {
                target: crate::utils::network::Target::with_ips(
                    "example.com".to_string(),
                    443,
                    vec!["192.0.2.1".parse().expect("IP literal")],
                )
                .expect("target"),
                per_ip_results: HashMap::new(),
                total_ips: failed_scans + 1,
                successful_scans: 1,
                failed_scans,
                total_duration_ms: 0,
                inconsistencies: Vec::new(),
                aggregated: empty_aggregated_result(),
            }),
            ..Default::default()
        },
        ..Default::default()
    }
}

/// A multi-IP scan in which each of `failed` could not be scanned, with its
/// error and the scan warning naming it, as the multi-IP scanner records
/// them.
pub(crate) fn multi_ip_scan_with_failed_addresses(failed: &[(&str, &str)]) -> ScanResults {
    let mut results = multi_ip_scan_with_failures(failed.len());
    let report = results
        .scan_metadata
        .multi_ip_report
        .as_mut()
        .expect("multi-IP report");
    for (ip, error) in failed {
        let ip: std::net::IpAddr = ip.parse().expect("IP literal");
        report.per_ip_results.insert(
            ip,
            crate::scanner::inconsistency::SingleIpScanResult {
                ip,
                scan_result: ScanResults::default(),
                scan_duration_ms: 0,
                error: Some(error.to_string()),
            },
        );
        results
            .scan_metadata
            .human_warnings
            .push(crate::scanner::results::failed_address_warning(ip, error));
    }
    results
}

/// Scan result with only an HTTP headers section: Observatory `score` (the
/// grade follows from it), the given test results, one issue description per
/// entry, an optional redirect hop and the served HSTS max-age (`None`: no
/// HSTS).
pub(crate) fn http_scan(
    score: u8,
    tests: &[(&str, &str)],
    issues: &[&str],
    redirect: Option<&str>,
    hsts_max_age: Option<u64>,
) -> ScanResults {
    use crate::http::headers::{HeaderIssue, IssueSeverity, IssueType};
    use crate::http::headers_advanced::{Grade, HstsAnalysis};
    use crate::http::tester::HeaderAnalysisResult;
    let headers = HeaderAnalysisResult {
        headers: HashMap::from([("x-request-id".to_string(), score.to_string())]),
        issues: issues
            .iter()
            .map(|description| HeaderIssue {
                header_name: "Content-Security-Policy".to_string(),
                severity: IssueSeverity::Medium,
                issue_type: IssueType::Missing,
                description: description.to_string(),
                recommendation: "Add it".to_string(),
                preload_status: None,
            })
            .collect(),
        score,
        grade: crate::http::observatory::grade_for_score(score),
        observatory_tests: tests
            .iter()
            .map(|(test, result)| crate::http::observatory::ObservatoryTest {
                test: test.to_string(),
                result: result.to_string(),
                modifier: 0,
            })
            .collect(),
        hsts_analysis: Some(HstsAnalysis {
            enabled: hsts_max_age.is_some(),
            max_age: hsts_max_age,
            include_subdomains: false,
            preload: false,
            details: String::new(),
            grade: Grade::A,
        }),
        hsts_preload: None,
        hpkp_analysis: None,
        cookie_analysis: None,
        datetime_check: None,
        banner_detection: None,
        reverse_proxy_detection: None,
        http_status_code: Some(200),
        redirect_location: None,
        redirect_chain: redirect
            .into_iter()
            .map(|location| crate::http::redirects::RedirectHop {
                status: 301,
                location: location.to_string(),
                not_followed: None,
            })
            .collect(),
        server_hostname: None,
    };
    ScanResults {
        http: Some(crate::scanner::HttpResults {
            http_headers: Some(headers),
        }),
        ..Default::default()
    }
}
