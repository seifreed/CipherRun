// HTTP security header and client simulation tables for the HTML report.
//
// The terminal, JSON and CSV reports carry the HTTP header grade, the HSTS
// policy (which decides the A+ rating) and the simulated client handshakes;
// these tables give the HTML report the same data. Sections that were not
// collected produce no table.

use super::pqc_tables::ReportTable;
use crate::scanner::ScanResults;

const ISSUE_HEADERS: [&str; 5] = [
    "Header",
    "Type",
    "Severity",
    "Description",
    "Recommendation",
];

const CLIENT_HEADERS: [&str; 7] = [
    "Client",
    "Result",
    "Protocol",
    "Cipher",
    "ALPN",
    "Handshake Time (ms)",
    "Error",
];

/// The Observatory tests that make up the header score, one row each with the
/// result Observatory reports and its score modifier (`+10`, `-5`, `+0`), or
/// `None` when no test ran. The score and grade come only from these, not from
/// the issue list, so without them a deduction (subresource integrity,
/// redirection, CORS) is invisible outside JSON and XML.
pub(crate) fn observatory_table(
    headers: &crate::http::tester::HeaderAnalysisResult,
) -> Option<ReportTable> {
    if headers.observatory_tests.is_empty() {
        return None;
    }
    Some(ReportTable {
        title: "Observatory Tests",
        subsection: true,
        key_value: false,
        headers: vec!["Test", "Result", "Modifier"],
        rows: headers
            .observatory_tests
            .iter()
            .map(|test| {
                vec![
                    test.test.clone(),
                    test.result.clone(),
                    format!("{:+}", test.modifier),
                ]
            })
            .collect(),
    })
}

fn or_na(value: Option<String>) -> String {
    value.unwrap_or_else(|| "N/A".to_string())
}

/// "HTTP Security Headers" (grade, score, HSTS) with its "Observatory Tests",
/// redirects and "Header Issues",
/// then "Client Simulation", each only when collected.
pub(crate) fn http_tables(results: &ScanResults) -> Vec<ReportTable> {
    let mut tables = Vec::new();

    if let Some(headers) = results.http_headers() {
        let hsts = headers.hsts_analysis.as_ref();
        let mut rows = vec![
            vec!["Grade".to_string(), headers.grade.to_string()],
            vec!["Score".to_string(), format!("{}/100", headers.score)],
            vec![
                "HSTS".to_string(),
                or_na(hsts.map(|hsts| hsts.details.clone())),
            ],
            vec![
                "HSTS Max-Age".to_string(),
                or_na(
                    hsts.and_then(|hsts| hsts.max_age)
                        .map(|age| age.to_string()),
                ),
            ],
        ];
        // Only present when the opt-in --hsts-preload lookup ran.
        if let Some(status) = &headers.hsts_preload {
            rows.push(vec!["HSTS Preload List".to_string(), status.summary()]);
        }
        tables.push(ReportTable {
            title: "HTTP Security Headers",
            subsection: false,
            key_value: true,
            headers: vec!["Field", "Value"],
            rows,
        });
        tables.extend(observatory_table(headers));

        if !headers.redirect_chain.is_empty() {
            tables.push(ReportTable {
                title: "HTTP Redirects",
                subsection: true,
                key_value: false,
                headers: vec!["Status", "Location", "Not Followed"],
                rows: headers
                    .redirect_chain
                    .iter()
                    .map(|hop| {
                        vec![
                            hop.status.to_string(),
                            hop.location.clone(),
                            hop.not_followed.map_or("", |stop| stop.label()).to_string(),
                        ]
                    })
                    .collect(),
            });
        }

        if !headers.issues.is_empty() {
            tables.push(ReportTable {
                title: "Header Issues",
                subsection: true,
                key_value: false,
                headers: ISSUE_HEADERS.to_vec(),
                rows: headers
                    .issues
                    .iter()
                    .map(|issue| {
                        vec![
                            issue.header_name.clone(),
                            format!("{:?}", issue.issue_type),
                            format!("{:?}", issue.severity),
                            issue.description.clone(),
                            issue.recommendation.clone(),
                        ]
                    })
                    .collect(),
            });
        }
    }

    if let Some(clients) = results.client_simulations().filter(|c| !c.is_empty()) {
        tables.push(ReportTable {
            title: "Client Simulation",
            subsection: false,
            key_value: false,
            headers: CLIENT_HEADERS.to_vec(),
            rows: clients
                .iter()
                .map(|client| {
                    vec![
                        client.client_name.clone(),
                        client_status(client).to_string(),
                        or_na(client.protocol.map(|protocol| protocol.to_string())),
                        or_na(client.cipher.clone()),
                        or_na(client.alpn.clone()),
                        or_na(client.handshake_time_ms.map(|ms| ms.to_string())),
                        or_na(client.error.clone()),
                    ]
                })
                .collect(),
        });
    }

    tables
}

fn client_status(client: &crate::client_sim::simulator::ClientSimulationResult) -> &'static str {
    if let Some(note) = client.client_certificate_note() {
        note
    } else if client.success {
        "Success"
    } else if client.inconclusive {
        "Inconclusive"
    } else {
        "Failed"
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::client_sim::simulator::ClientSimulationResult;
    use crate::http::headers::{HeaderIssue, IssueSeverity, IssueType};
    use crate::http::headers_advanced::{Grade, HstsAnalysis};
    use crate::http::tester::{HeaderAnalysisResult, SecurityGrade};
    use crate::protocols::Protocol;
    use crate::scanner::{AdvancedResults, HttpResults};

    fn headers(hsts: Option<HstsAnalysis>, issues: Vec<HeaderIssue>) -> HeaderAnalysisResult {
        HeaderAnalysisResult {
            headers: Default::default(),
            issues,
            score: 90,
            grade: SecurityGrade::A,
            hsts_analysis: hsts,
            hsts_preload: None,
            hpkp_analysis: None,
            cookie_analysis: None,
            datetime_check: None,
            banner_detection: None,
            reverse_proxy_detection: None,
            http_status_code: None,
            redirect_location: None,
            redirect_chain: Vec::new(),
            observatory_tests: Vec::new(),
            server_hostname: None,
        }
    }

    fn client(success: bool) -> ClientSimulationResult {
        ClientSimulationResult {
            client_name: "Chrome 101 (Win 10)".to_string(),
            inconclusive: false,
            client_certificate_required: false,
            client_id: "chrome_101_win10".to_string(),
            success,
            protocol: success.then_some(Protocol::TLS13),
            cipher: success.then(|| "TLS_AES_128_GCM_SHA256".to_string()),
            error: (!success).then(|| "handshake failure".to_string()),
            handshake_time_ms: success.then_some(12),
            alpn: success.then(|| "h2".to_string()),
            key_exchange: None,
            forward_secrecy: success,
            certificate_type: None,
        }
    }

    fn with_http(header_result: HeaderAnalysisResult) -> ScanResults {
        ScanResults {
            http: Some(HttpResults {
                http_headers: Some(header_result),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn client_status_distinguishes_inconclusive_simulations() {
        let mut inconclusive = client(false);
        inconclusive.inconclusive = true;
        assert_eq!(client_status(&client(true)), "Success");
        assert_eq!(client_status(&client(false)), "Failed");
        assert_eq!(client_status(&inconclusive), "Inconclusive");
        let mut needs_certificate = client(true);
        needs_certificate.client_certificate_required = true;
        assert_eq!(
            client_status(&needs_certificate),
            "Client certificate required"
        );
    }

    #[test]
    fn nothing_collected_produces_no_table() {
        assert!(http_tables(&ScanResults::default()).is_empty());
        let no_clients = ScanResults {
            advanced: Some(AdvancedResults {
                client_simulations: Some(Vec::new()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(http_tables(&no_clients).is_empty());
    }

    #[test]
    fn headers_hsts_issues_and_clients_are_tabulated() {
        let hsts = HstsAnalysis {
            enabled: true,
            max_age: Some(31_536_000),
            include_subdomains: true,
            preload: false,
            details: "HSTS: max-age=31536000 (365 days)".to_string(),
            grade: Grade::A,
        };
        let issue = HeaderIssue {
            header_name: "Content-Security-Policy".to_string(),
            severity: IssueSeverity::Medium,
            issue_type: IssueType::Missing,
            description: "CSP header is missing".to_string(),
            recommendation: "Add Content-Security-Policy".to_string(),
            preload_status: None,
        };
        let mut results = with_http(headers(Some(hsts), vec![issue]));
        results.advanced = Some(AdvancedResults {
            client_simulations: Some(vec![client(true), client(false)]),
            ..Default::default()
        });

        let tables = http_tables(&results);
        let titles: Vec<_> = tables.iter().map(|table| table.title).collect();
        assert_eq!(
            titles,
            vec![
                "HTTP Security Headers",
                "Header Issues",
                "Client Simulation"
            ]
        );
        assert!(tables[0].key_value);
        assert_eq!(
            tables[0].rows,
            vec![
                vec!["Grade", "A"],
                vec!["Score", "90/100"],
                vec!["HSTS", "HSTS: max-age=31536000 (365 days)"],
                vec!["HSTS Max-Age", "31536000"],
            ]
        );
        assert!(tables[1].subsection);
        assert_eq!(
            tables[1].rows[0],
            vec![
                "Content-Security-Policy",
                "Missing",
                "Medium",
                "CSP header is missing",
                "Add Content-Security-Policy"
            ]
        );
        assert_eq!(
            tables[2].rows,
            vec![
                vec![
                    "Chrome 101 (Win 10)",
                    "Success",
                    "TLS 1.3",
                    "TLS_AES_128_GCM_SHA256",
                    "h2",
                    "12",
                    "N/A"
                ],
                vec![
                    "Chrome 101 (Win 10)",
                    "Failed",
                    "N/A",
                    "N/A",
                    "N/A",
                    "N/A",
                    "handshake failure"
                ],
            ]
        );
    }

    #[test]
    fn hsts_preload_status_adds_a_row_only_when_looked_up() {
        let mut header_result = headers(None, Vec::new());
        assert_eq!(
            http_tables(&with_http(header_result.clone()))[0].rows.len(),
            4
        );

        header_result.hsts_preload = Some(crate::http::hsts_preload::PreloadStatus {
            domain: "www.example.com".to_string(),
            state: crate::http::hsts_preload::PreloadState::Preloaded,
            list_status: Some("preloaded".to_string()),
            preloaded_domain: Some("example.com".to_string()),
            source: crate::http::hsts_preload::PreloadSource::Api,
        });
        let tables = http_tables(&with_http(header_result));
        assert_eq!(
            tables[0].rows[4],
            vec!["HSTS Preload List", "preloaded (via example.com)"]
        );
    }

    #[test]
    fn observatory_tests_follow_the_header_grade() {
        let mut header_result = headers(None, Vec::new());
        header_result.observatory_tests = vec![
            crate::http::observatory::ObservatoryTest {
                test: "subresource-integrity".to_string(),
                result: "sri-not-implemented-but-external-scripts-loaded-securely".to_string(),
                modifier: -5,
            },
            crate::http::observatory::ObservatoryTest {
                test: "referrer-policy".to_string(),
                result: "referrer-policy-private".to_string(),
                modifier: 5,
            },
        ];
        let tables = http_tables(&with_http(header_result));
        assert_eq!(tables[1].title, "Observatory Tests");
        assert!(tables[1].subsection);
        assert_eq!(tables[1].headers, ["Test", "Result", "Modifier"]);
        assert_eq!(
            tables[1].rows,
            [
                [
                    "subresource-integrity",
                    "sri-not-implemented-but-external-scripts-loaded-securely",
                    "-5"
                ],
                ["referrer-policy", "referrer-policy-private", "+5"],
            ]
        );
    }

    #[test]
    fn missing_hsts_and_no_issues_show_na_without_issue_table() {
        let tables = http_tables(&with_http(headers(None, Vec::new())));
        assert_eq!(tables.len(), 1);
        assert_eq!(tables[0].rows[2], vec!["HSTS", "N/A"]);
        assert_eq!(tables[0].rows[3], vec!["HSTS Max-Age", "N/A"]);
    }
}
