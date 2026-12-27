use super::*;
use crate::error::TlsError;
use crate::protocols::{Protocol, ProtocolTestResult};
use crate::rating::grader::Grade;
use crate::rating::scoring::RatingResult;
use crate::scanner::{CertificateAnalysisResult, RatingResults, ScanResults};
use crate::{
    certificates::parser::{CertificateChain, CertificateInfo},
    certificates::validator::ValidationResult,
};
use std::io::Write;
use std::sync::{Arc, Mutex};

#[cfg(unix)]
fn write_mx_command(directory: &std::path::Path, name: &str, body: &str) {
    use std::os::unix::fs::PermissionsExt;

    let path = directory.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(path, permissions).unwrap();
}

struct CapturedLog(Arc<Mutex<Vec<u8>>>);

struct CapturedLogWriter(Arc<Mutex<Vec<u8>>>);

impl Write for CapturedLogWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedLog {
    type Writer = CapturedLogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        CapturedLogWriter(self.0.clone())
    }
}

fn mx(priority: u16, hostname: &str) -> MxRecord {
    MxRecord {
        priority,
        hostname: hostname.to_string(),
    }
}

fn certificate_result(certificate: Option<CertificateInfo>) -> CertificateAnalysisResult {
    CertificateAnalysisResult {
        sct_delivery: None,
        chain: CertificateChain {
            certificates: certificate.into_iter().collect(),
            chain_length: 1,
            chain_size_bytes: 0,
        },
        validation: ValidationResult {
            verified_path: None,
            valid: true,
            issues: Vec::new(),
            trust_chain_valid: true,
            hostname_match: true,
            not_expired: true,
            signature_valid: true,
            trusted_ca: None,
            platform_trust: None,
        },
        revocation: None,
    }
}

fn assert_mx_records(records: &[MxRecord], expected: &[(u16, &str)]) {
    assert_eq!(records.len(), expected.len());
    for (record, (priority, hostname)) in records.iter().zip(expected) {
        assert_eq!(record.priority, *priority);
        assert_eq!(record.hostname, *hostname);
    }
}

#[test]
fn mx_scan_failure_events_include_outcome_and_redact_host_and_error() {
    let output = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(CapturedLog(output.clone()))
        .finish();
    let result = Err(TlsError::Other("password=must-not-appear".into()));
    let success = Ok(ScanResults::default());

    crate::test_tracing::with_subscriber(subscriber, || {
        log_mx_server_scan(1, 3, 5, std::time::Duration::from_millis(8), &success);
        log_mx_server_scan(2, 3, 10, std::time::Duration::from_millis(12), &result);
        log_mx_scan_summary(3, 2, 123);
        log_mx_scan_summary(1, 1, 7);
    });

    let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
    assert!(output.contains("dns.mx.server_scan.completed"), "{output}");
    assert!(output.contains("dns.mx.server_scan.failed"), "{output}");
    assert!(output.contains("scan_index=2"), "{output}");
    assert!(output.contains("total_records=3"), "{output}");
    assert!(output.contains("priority=10"), "{output}");
    assert!(output.contains("dns.mx.scan.completed"), "{output}");
    assert!(output.contains("failed_scans=1"), "{output}");
    assert!(output.contains("partial_failure"), "{output}");
    assert!(
        output.lines().any(|line| {
            line.contains("dns.mx.scan.completed")
                && line.contains("successful_scans=1")
                && line.contains("outcome=\"success\"")
        }),
        "{output}"
    );
    assert!(!output.contains("mx.private.example"), "{output}");
    assert!(!output.contains("password=must-not-appear"), "{output}");
}

#[test]
fn test_mx_record_creation() {
    assert_mx_records(&[mx(10, "mx.example.com")], &[(10, "mx.example.com")]);
}

#[cfg(unix)]
#[tokio::test]
async fn default_mx_resolver_uses_dig_fallback_and_reports_missing_commands() {
    const CHILD_MODE: &str = "CIPHERRUN_MX_RESOLVER_TEST_CHILD";
    if let Ok(mode) = std::env::var(CHILD_MODE) {
        let result = MxTester::new("example.com".to_string())
            .query_mx_records()
            .await;
        match mode.as_str() {
            "dig" => assert_mx_records(
                &result.unwrap(),
                &[(10, "a.example.com"), (10, "mx.example.com")],
            ),
            "fallback" => assert_mx_records(&result.unwrap(), &[(20, "mx.example.org")]),
            "empty" | "null_mx" => assert!(
                matches!(result, Err(crate::TlsError::DnsResolutionFailed { ref hostname, .. }) if hostname == "example.com"),
                "a domain without MX records is a user-facing DNS failure: {result:?}"
            ),
            "missing" | "missing_commands" => assert!(result.is_err()),
            _ => panic!("unknown MX resolver fixture mode"),
        }
        return;
    }

    let current_exe = std::env::current_exe().unwrap();
    let scenarios = [
        // Equal priorities come back in rotating order: sorted by name, deduplicated.
        (
            "dig",
            Some("printf '10 mx.example.com.\\n10 a.example.com.\\n10 mx.example.com.\\n'"),
            None,
        ),
        (
            "fallback",
            Some("exit 1"),
            Some("printf 'example.com mail exchanger = 20 mx.example.org.\\n'"),
        ),
        ("empty", Some("printf '; no MX records\\n'"), None),
        ("null_mx", Some("printf '0 .\\n'"), None),
        ("missing", Some("exit 1"), None),
        ("missing_commands", None, None),
    ];

    for (mode, dig_script, nslookup_script) in scenarios {
        let directory = tempfile::tempdir().unwrap();
        if let Some(script) = dig_script {
            write_mx_command(directory.path(), "dig", script);
        }
        if let Some(script) = nslookup_script {
            write_mx_command(directory.path(), "nslookup", script);
        }
        let output = std::process::Command::new(&current_exe)
            .args([
                "--exact",
                "utils::mx::tests::default_mx_resolver_uses_dig_fallback_and_reports_missing_commands",
                "--nocapture",
            ])
            .env(CHILD_MODE, mode)
            .env("PATH", directory.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "MX fixture {mode} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[tokio::test]
async fn serial_and_parallel_mx_scans_preserve_records_when_targets_are_invalid() {
    let tester = MxTester::new("example.com".to_string());
    let request = crate::application::ScanRequest::default();
    let records = [mx(20, "invalid host"), mx(10, "also invalid")];

    let serial = tester
        .scan_all_mx_serial(&records, &request)
        .await
        .expect("serial fan-out should collect per-host errors");
    assert_eq!(serial.len(), 2);
    assert_eq!(serial[0].0.priority, 20);
    assert!(serial.iter().all(|(_, result)| result.is_err()));

    let parallel = tester
        .scan_all_mx_parallel(&records, &request, 1)
        .await
        .expect("parallel fan-out should collect per-host errors");
    assert_eq!(parallel.len(), 2);
    assert_eq!(parallel[0].0.priority, 20);
    assert!(parallel.iter().all(|(_, result)| result.is_err()));
}

#[tokio::test]
async fn mx_lookup_rejects_invalid_domains_and_malformed_resolver_output() {
    let tester = MxTester::new("localhost".to_string());
    assert!(tester.query_mx_records().await.is_err());
    assert!(tester.parse_dig_output(&[0xff]).is_err());
    assert!(tester.parse_dig_output(b"10\n").is_err());
    assert!(tester.parse_nslookup_output(&[0xff]).is_err());
    assert!(
        tester
            .parse_nslookup_output(b"example.com mail exchanger =")
            .is_err()
    );
    assert!(
        tester
            .parse_nslookup_output(b"example.com mail exchanger = 10")
            .is_err()
    );
}

#[tokio::test]
async fn custom_mx_resolver_sorts_local_dns_answers_by_priority() {
    use tracing::instrument::WithSubscriber;

    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind local DNS fixture");
    let resolver = socket.local_addr().expect("read local DNS address");
    let server = tokio::spawn(async move {
        let mut request = [0u8; 2048];
        let (length, peer) = socket
            .recv_from(&mut request)
            .await
            .expect("receive DNS query");
        let request = &request[..length];
        let mut question_end = 12;
        loop {
            let label_length = usize::from(request[question_end]);
            question_end += 1;
            if label_length == 0 {
                break;
            }
            question_end += label_length;
        }
        question_end += 4;

        let mut response = request[..question_end].to_vec();
        response[2] |= 0x80;
        response[3] |= 0x80;
        response[6..8].copy_from_slice(&2u16.to_be_bytes());
        response[8..12].fill(0);
        for (priority, hostname) in [(20u16, "mx20.example.com"), (10, "mx10.example.com")] {
            let mut rdata = priority.to_be_bytes().to_vec();
            for label in hostname.split('.') {
                rdata.push(label.len() as u8);
                rdata.extend_from_slice(label.as_bytes());
            }
            rdata.push(0);

            response.extend_from_slice(&[0xc0, 0x0c]);
            response.extend_from_slice(&15u16.to_be_bytes());
            response.extend_from_slice(&1u16.to_be_bytes());
            response.extend_from_slice(&60u32.to_be_bytes());
            response.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            response.extend_from_slice(&rdata);
        }
        socket
            .send_to(&response, peer)
            .await
            .expect("send DNS response");
    });

    let tester = MxTester::with_resolvers("example.com".to_string(), vec![resolver.to_string()]);
    let output = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(CapturedLog(output.clone()))
        .finish();
    let result = tester
        .query_mx_records()
        .with_subscriber(crate::test_tracing::dispatch(subscriber))
        .await;
    server
        .await
        .expect("DNS fixture should receive and answer a query");
    let records = result.expect("custom resolver should return MX records");

    assert_mx_records(
        &records,
        &[(10, "mx10.example.com"), (20, "mx20.example.com")],
    );

    let logs = String::from_utf8(output.lock().unwrap().clone()).unwrap();
    let events: Vec<serde_json::Value> = logs
        .lines()
        .map(|line| serde_json::from_str(line).expect("MX lookup logs should be JSON"))
        .collect();
    assert!(events.iter().any(|event| {
        event["fields"]["event_name"] == "dns.mx.lookup.started"
            && event["fields"]["operation"] == "query_mx_records"
    }));
    assert!(events.iter().any(|event| {
        event["fields"]["event_name"] == "dns.mx.lookup.completed"
            && event["fields"]["outcome"] == "success"
            && event["fields"]["record_count"] == 2
    }));
}

#[tokio::test]
async fn custom_mx_resolver_without_records_emits_terminal_failure() {
    use tracing::instrument::WithSubscriber;

    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind local DNS fixture");
    let resolver = socket.local_addr().expect("read local DNS address");
    let server = tokio::spawn(async move {
        let mut request = [0u8; 2048];
        let (length, peer) = socket
            .recv_from(&mut request)
            .await
            .expect("receive DNS query");
        let mut response = request[..length].to_vec();
        response[2] |= 0x80;
        response[3] |= 0x80;
        response[6..12].fill(0);
        socket
            .send_to(&response, peer)
            .await
            .expect("send empty DNS response");
    });

    let tester = MxTester::with_resolvers("example.com".to_string(), vec![resolver.to_string()]);
    let output = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::WARN)
        .with_writer(CapturedLog(output.clone()))
        .finish();
    let error = tester
        .query_mx_records()
        .with_subscriber(crate::test_tracing::dispatch(subscriber))
        .await
        .expect_err("empty MX answers should fail");
    server
        .await
        .expect("DNS fixture should receive and answer a query");
    assert!(
        error.to_string().contains("no records found"),
        "unexpected MX lookup error: {error}"
    );

    let logs = String::from_utf8(output.lock().unwrap().clone()).unwrap();
    let events: Vec<serde_json::Value> = logs
        .lines()
        .map(|line| serde_json::from_str(line).expect("MX failure logs should be JSON"))
        .collect();
    assert!(events.iter().any(|event| {
        event["fields"]["event_name"] == "dns.mx.lookup.failed"
            && event["fields"]["outcome"] == "failed"
            && event["fields"]["error_code"] == "invalid_handshake"
    }));
    assert!(!logs.contains("example.com"));
}

#[tokio::test]
async fn serial_and_parallel_mx_scans_keep_host_failures_and_log_partial_outcomes() {
    use tracing::instrument::WithSubscriber;

    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind local DNS fixture");
    let resolver = socket.local_addr().expect("read local DNS address");
    let (finished_tx, finished_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut finished_rx = finished_rx;
        loop {
            let mut query = [0u8; 2048];
            tokio::select! {
                _ = &mut finished_rx => break,
                received = socket.recv_from(&mut query) => {
                    let (length, peer) = received.expect("receive DNS query");
                    let query = &query[..length];
                    let mut question_end = 12;
                    loop {
                        let label_length = usize::from(query[question_end]);
                        question_end += 1;
                        if label_length == 0 {
                            break;
                        }
                        question_end += label_length;
                    }
                    question_end += 4;

                    let is_mx = query[question_end - 4..question_end - 2]
                        == 15u16.to_be_bytes();
                    let mut response = query[..question_end].to_vec();
                    response[2] |= 0x80;
                    response[3] |= 0x80;
                    response[6..8].copy_from_slice(&u16::from(is_mx).to_be_bytes());
                    response[8..12].fill(0);
                    if is_mx {
                        let mut exchange = 10u16.to_be_bytes().to_vec();
                        exchange.extend_from_slice(&[0x02, 0x6d, 0x78, 0x07]);
                        exchange.extend_from_slice(b"example");
                        exchange.extend_from_slice(&[0x04]);
                        exchange.extend_from_slice(b"test");
                        exchange.push(0);
                        response.extend_from_slice(&[0xc0, 0x0c]);
                        response.extend_from_slice(&15u16.to_be_bytes());
                        response.extend_from_slice(&1u16.to_be_bytes());
                        response.extend_from_slice(&60u32.to_be_bytes());
                        response.extend_from_slice(&(exchange.len() as u16).to_be_bytes());
                        response.extend_from_slice(&exchange);
                    }
                    socket.send_to(&response, peer).await.expect("send DNS response");
                }
            }
        }
    });

    let tester = MxTester::with_resolvers("example.test".to_string(), vec![resolver.to_string()]);
    let request = crate::application::ScanRequest {
        network: crate::application::scan_request::ScanRequestNetwork {
            resolvers: vec![resolver.to_string()],
            ..Default::default()
        },
        ..Default::default()
    };
    let output = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::INFO)
        .with_writer(CapturedLog(output.clone()))
        .finish();
    let dispatch = crate::test_tracing::dispatch(subscriber);
    let mut scan_results = Vec::new();
    for parallel in [false, true] {
        scan_results.push(
            tester
                .scan_all_mx(&request, parallel, 2)
                .with_subscriber(dispatch.clone())
                .await
                .expect("MX fan-out should retain the per-host failure"),
        );
    }
    finished_tx.send(()).expect("DNS fixture should still run");
    server.await.expect("DNS fixture should stop cleanly");

    for results in &scan_results {
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].0.hostname, "mx.example.test");
        assert!(results[0].1.is_err());
    }

    let logs = String::from_utf8(output.lock().unwrap().clone()).unwrap();
    let events: Vec<serde_json::Value> = logs
        .lines()
        .map(|line| serde_json::from_str(line).expect("MX scan logs should be JSON"))
        .collect();
    assert_eq!(
        events
            .iter()
            .filter(|event| {
                event["fields"]["event_name"] == "dns.mx.scan.completed"
                    && event["fields"]["outcome"] == "partial_failure"
                    && event["fields"]["failed_scans"] == 1
            })
            .count(),
        2
    );
}

#[test]
fn test_parse_dig_output() {
    let tester = MxTester::new("example.com".to_string());
    let output = b"10 mx1.example.com.\n20 mx2.example.com.\n";

    let records = tester
        .parse_dig_output(output)
        .expect("test assertion should succeed");
    assert_mx_records(
        &records,
        &[(10, "mx1.example.com"), (20, "mx2.example.com")],
    );
}

#[test]
fn test_parse_nslookup_output() {
    let tester = MxTester::new("example.com".to_string());
    let output = b"example.com\tmail exchanger = 5 mx1.example.com.\nexample.com\tmail exchanger = 10 mx2.example.com.\n";

    let records = tester
        .parse_nslookup_output(output)
        .expect("test assertion should succeed");
    assert_mx_records(&records, &[(5, "mx1.example.com"), (10, "mx2.example.com")]);
}

#[test]
fn test_parse_nslookup_output_is_case_insensitive() {
    let tester = MxTester::new("example.com".to_string());
    let output = b"example.com\tMAIL EXCHANGER = 15 MX.EXAMPLE.COM.\n";

    let records = tester
        .parse_nslookup_output(output)
        .expect("test assertion should succeed");
    assert_mx_records(&records, &[(15, "MX.EXAMPLE.COM")]);
}

#[test]
fn test_parse_dig_output_handles_whitespace() {
    let tester = MxTester::new("example.com".to_string());
    let output = b" 10   mx1.example.com. \n\n  30\tmx3.example.com.\n";

    let records = tester
        .parse_dig_output(output)
        .expect("test assertion should succeed");
    assert_mx_records(
        &records,
        &[(10, "mx1.example.com"), (30, "mx3.example.com")],
    );
}

#[test]
fn test_parse_dig_output_skips_comment_lines() {
    let tester = MxTester::new("example.com".to_string());
    let output = b";; communications error to 127.0.0.1#53\n10 mx1.example.com.\n";

    let records = tester
        .parse_dig_output(output)
        .expect("comment lines should be ignored");
    assert_mx_records(&records, &[(10, "mx1.example.com")]);
}

#[test]
fn test_generate_mx_summary() {
    let mx1 = mx(10, "mx1.example.com");
    let mx2 = mx(20, "mx2.example.com");

    let rating = RatingResult {
        grade: Grade::A,
        score: 95,
        certificate_score: 90,
        protocol_score: 95,
        key_exchange_score: 95,
        cipher_strength_score: 95,
        warnings: vec![],
    };

    let mut ok_result = ScanResults {
        rating: Some(RatingResults {
            ssl_rating: Some(rating),
        }),
        ..Default::default()
    };
    ok_result.add_human_warning("Analyzing Certificate could not complete: 454 4.7.0");

    let results: Vec<(MxRecord, Result<ScanResults>)> = vec![
        (mx1, Ok(ok_result)),
        (mx2, Err(TlsError::Other("fail".to_string()))),
    ];

    let summary = MxTester::generate_mx_summary(&results);
    // A host's scan warnings explain its row (the per-host report is not shown).
    assert!(summary.contains("    ! ") && summary.contains("could not complete: 454 4.7.0"));
    assert!(summary.contains("MX RECORDS SCAN SUMMARY"));
    assert!(summary.contains("Successful"));
    assert!(summary.contains("Failed"));
    assert!(summary.contains("A"));
}

/// `dig +short MX www.github.com` prints the CNAME target first; the MX
/// records of the alias follow (RFC 5321 section 5.1).
#[test]
fn test_parse_dig_output_skips_the_cname_target() {
    let tester = MxTester::new("www.example.com".to_string());
    let output = b"example.com.\n0 mx.example.net.\n";
    let records = tester
        .parse_dig_output(output)
        .expect("a CNAME line is not a malformed MX line");
    assert_mx_records(&records, &[(0, "mx.example.net")]);
    // An alias to a name without MX records leaves none.
    let records = tester
        .parse_dig_output(b"www.example.com.cdn.net.\nedge.example.org.\n")
        .unwrap();
    assert!(records.is_empty());
}

#[test]
fn test_parse_dig_output_rejects_invalid_priority() {
    let tester = MxTester::new("example.com".to_string());
    let output = b"x mx.example.com.\n";

    let err = tester
        .parse_dig_output(output)
        .expect_err("invalid MX priority should fail");
    assert!(err.to_string().contains("Invalid dig MX priority"));
}

#[test]
fn test_parse_dig_output_rejects_invalid_mx_hostname() {
    let tester = MxTester::new("example.com".to_string());
    let err = tester
        .parse_dig_output(b"10 bad/host.example.\n")
        .expect_err("invalid MX hostname should fail");

    assert!(err.to_string().contains("Invalid MX hostname"));
}

#[test]
fn test_parse_dig_output_rejects_ip_literal_mx_hostname() {
    let tester = MxTester::new("example.com".to_string());
    let err = tester
        .parse_dig_output(b"10 127.0.0.1.\n")
        .expect_err("MX exchange must be a hostname");

    assert!(err.to_string().contains("IP-like host"));
}

#[test]
fn test_parse_dig_output_rejects_obfuscated_ip_hostname() {
    let tester = MxTester::new("example.com".to_string());
    let err = tester
        .parse_dig_output(b"10 127.1.\n")
        .expect_err("obfuscated MX exchange must be a hostname");

    assert!(err.to_string().contains("obfuscated IP"));
}

#[test]
fn test_parse_dig_output_rejects_private_mx_hostname() {
    let tester = MxTester::new("example.com".to_string());
    let err = tester
        .parse_dig_output(b"10 localhost.\n")
        .expect_err("private MX exchange must be rejected");

    assert!(err.to_string().contains("private/local host"));
}

#[test]
fn test_parse_nslookup_output_rejects_invalid_priority() {
    let tester = MxTester::new("example.com".to_string());
    let output = b"example.com mail exchanger = x mx.example.com.\n";

    let err = tester
        .parse_nslookup_output(output)
        .expect_err("invalid MX priority should fail");
    assert!(err.to_string().contains("Invalid nslookup MX priority"));
}

#[test]
fn test_generate_mx_summary_without_grades() {
    let mx = mx(5, "mx.example.com");

    let results: Vec<(MxRecord, Result<ScanResults>)> = vec![(mx, Ok(ScanResults::default()))];
    let summary = MxTester::generate_mx_summary(&results);

    assert!(summary.contains("Individual MX Server Results"));
    assert!(!summary.contains("SSL Labs Grade Distribution"));
}

#[test]
fn mx_summary_reports_certificate_state_and_only_confirmed_vulnerabilities() {
    let mut invalid_chain = certificate_result(Some(CertificateInfo::default()));
    invalid_chain.validation.valid = false;
    let results = vec![
        (
            mx(10, "mx1.example.com"),
            Ok(ScanResults {
                certificate_chain: Some(certificate_result(Some(CertificateInfo::default()))),
                vulnerabilities: vec![
                    crate::vulnerabilities::VulnerabilityResult {
                        vuln_type: crate::vulnerabilities::VulnerabilityType::Heartbleed,
                        vulnerable: true,
                        not_executed: false,
                        inconclusive: false,
                        details: "confirmed".to_string(),
                        cve: None,
                        cwe: None,
                        severity: crate::vulnerabilities::Severity::High,
                    },
                    crate::vulnerabilities::VulnerabilityResult {
                        vuln_type: crate::vulnerabilities::VulnerabilityType::POODLE,
                        vulnerable: true,
                        not_executed: false,
                        inconclusive: true,
                        details: "inconclusive".to_string(),
                        cve: None,
                        cwe: None,
                        severity: crate::vulnerabilities::Severity::High,
                    },
                ],
                ..Default::default()
            }),
        ),
        (
            mx(20, "mx2.example.com"),
            Ok(ScanResults {
                certificate_chain: Some(invalid_chain),
                ..Default::default()
            }),
        ),
    ];

    let summary = MxTester::generate_mx_summary(&results);

    assert!(summary.contains("Cert:"));
    assert!(summary.contains("Vulns: 1 (1 potential)"), "{summary}");
    // mx2 ran no vulnerability check (the default --mx scan has none): it
    // is not a clean 0.
    assert!(summary.contains("Vulns: not tested"), "{summary}");
}

#[test]
fn vulnerability_summary_cell_separates_clean_unsettled_and_untested_hosts() {
    use crate::vulnerabilities::{VulnerabilityResult, VulnerabilityType, summary_cell};
    colored::control::set_override(false);
    let check = |vulnerable, inconclusive| VulnerabilityResult {
        vuln_type: VulnerabilityType::Heartbleed,
        vulnerable,
        not_executed: false,
        inconclusive,
        details: String::new(),
        cve: None,
        cwe: None,
        severity: crate::vulnerabilities::Severity::High,
    };
    assert_eq!(summary_cell(&[]).to_string(), "not tested");
    assert_eq!(summary_cell(&[check(false, false)]).to_string(), "0");
    assert_eq!(
        summary_cell(&[check(false, false), check(false, true)]).to_string(),
        "0 (1 inconclusive)"
    );
    assert_eq!(summary_cell(&[check(true, false)]).to_string(), "1");
    // Regression: potential exposures and checks a lost target left unrun
    // were counted as inconclusive, while the host's own report lists each
    // status apart.
    let not_run = VulnerabilityResult::not_executed(VulnerabilityType::ROBOT, "Not run");
    assert_eq!(
        summary_cell(&[check(false, false), not_run.clone()]).to_string(),
        "0 (1 not run)"
    );
    assert_eq!(
        summary_cell(&[check(true, true)]).to_string(),
        "0 (1 potential)"
    );
    assert_eq!(
        summary_cell(&[
            check(true, false),
            check(true, true),
            check(false, true),
            not_run.clone(),
            not_run
        ])
        .to_string(),
        "1 (1 potential, 1 inconclusive, 2 not run)"
    );
}

#[test]
fn test_generate_mx_summary_error_line() {
    let mx = mx(5, "mx.example.com");
    let results: Vec<(MxRecord, Result<ScanResults>)> =
        vec![(mx, Err(TlsError::Other("fail".to_string())))];

    let summary = MxTester::generate_mx_summary(&results);
    assert!(summary.contains("ERROR"));
    assert!(summary.contains("fail"));
}

#[test]
fn test_generate_mx_summary_grade_distribution_multiple() {
    let mx1 = mx(10, "mx1.example.com");
    let mx2 = mx(20, "mx2.example.com");

    let rating_a = RatingResult {
        grade: Grade::A,
        score: 95,
        certificate_score: 90,
        protocol_score: 95,
        key_exchange_score: 95,
        cipher_strength_score: 95,
        warnings: vec![],
    };
    let rating_b = RatingResult {
        grade: Grade::B,
        score: 70,
        certificate_score: 80,
        protocol_score: 70,
        key_exchange_score: 70,
        cipher_strength_score: 70,
        warnings: vec![],
    };

    let ok_a = ScanResults {
        rating: Some(RatingResults {
            ssl_rating: Some(rating_a),
        }),
        ..Default::default()
    };

    let ok_b = ScanResults {
        rating: Some(RatingResults {
            ssl_rating: Some(rating_b),
        }),
        ..Default::default()
    };

    let results: Vec<(MxRecord, Result<ScanResults>)> = vec![(mx1, Ok(ok_a)), (mx2, Ok(ok_b))];

    let summary = MxTester::generate_mx_summary(&results);
    assert!(summary.contains("SSL Labs Grade Distribution"));
    assert!(summary.contains("A: 1"));
    assert!(summary.contains("B: 1"));
}

#[test]
fn test_parse_dig_output_empty() {
    let tester = MxTester::new("example.com".to_string());
    let output = b"";
    let records = tester
        .parse_dig_output(output)
        .expect("test assertion should succeed");
    assert!(records.is_empty());
}

#[test]
fn test_parse_dig_output_skips_null_mx() {
    let tester = MxTester::new("example.com".to_string());
    let records = tester
        .parse_dig_output(b"0 .\n")
        .expect("null MX should parse");

    assert!(records.is_empty());
}

#[test]
fn test_parse_nslookup_output_empty() {
    let tester = MxTester::new("example.com".to_string());
    let output = b"example.com has no mail exchanger\n";
    let records = tester
        .parse_nslookup_output(output)
        .expect("test assertion should succeed");
    assert!(records.is_empty());
}

#[test]
fn test_parse_nslookup_output_skips_null_mx() {
    let tester = MxTester::new("example.com".to_string());
    let records = tester
        .parse_nslookup_output(b"example.com mail exchanger = 0 .\n")
        .expect("null MX should parse");

    assert!(records.is_empty());
}

#[test]
fn test_generate_mx_summary_with_failures() {
    let mx = mx(10, "mx.example.com");
    let results: Vec<(MxRecord, Result<ScanResults>)> = vec![
        (mx.clone(), Ok(ScanResults::default())),
        (mx, Err(TlsError::Other("fail".to_string()))),
    ];

    let summary = MxTester::generate_mx_summary(&results);
    assert!(summary.contains("Failed"));
}

#[test]
fn test_parse_nslookup_output_trims_dot_and_spaces() {
    let tester = MxTester::new("example.com".to_string());
    let output = b"example.com mail exchanger = 10 mx.example.com.  \n";
    let records = tester
        .parse_nslookup_output(output)
        .expect("test assertion should succeed");
    assert_mx_records(&records, &[(10, "mx.example.com")]);
}

#[tokio::test]
async fn test_query_mx_records_rejects_invalid_domain_before_lookup() {
    use tracing::instrument::WithSubscriber;

    let tester = MxTester::new("example.com/path".to_string());
    let output = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::WARN)
        .with_writer(CapturedLog(output.clone()))
        .finish();

    let err = tester
        .query_mx_records()
        .with_subscriber(crate::test_tracing::dispatch(subscriber))
        .await
        .expect_err("invalid MX domain should fail before lookup");
    assert!(err.to_string().contains("Invalid MX domain"));

    let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
    let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
    assert_eq!(event["level"], "WARN");
    assert_eq!(event["fields"]["event_name"], "dns.mx.lookup.failed");
    assert_eq!(event["fields"]["operation"], "query_mx_records");
    assert_eq!(event["fields"]["error_type"], "mx_lookup");
    assert_eq!(event["fields"]["error_code"], "invalid_input");
    assert_eq!(event["fields"]["outcome"], "failed");
    assert!(event["fields"]["duration_ms"].is_number());
    assert!(!output.contains("example.com/path"));
}

#[test]
fn test_synthetic_backend_ip_does_not_collide_at_u16_boundary() {
    assert_ne!(synthetic_backend_ip(65_534), synthetic_backend_ip(65_535));
}

#[test]
fn certificate_chain_signatures_use_fingerprint_der_and_metadata_fallbacks() {
    let fingerprint = CertificateInfo {
        fingerprint_sha256: Some("sha256:value".to_string()),
        ..Default::default()
    };
    assert_eq!(
        certificate_chain_signature(&certificate_result(Some(fingerprint))),
        "fp:sha256:value"
    );

    let der = CertificateInfo {
        der_bytes: vec![0xab, 0xcd],
        ..Default::default()
    };
    assert_eq!(
        certificate_chain_signature(&certificate_result(Some(der))),
        "der:abcd"
    );

    let metadata = CertificateInfo {
        subject: "subject".to_string(),
        issuer: "issuer".to_string(),
        serial_number: "serial".to_string(),
        not_before: "start".to_string(),
        not_after: "end".to_string(),
        ..Default::default()
    };
    assert_eq!(
        certificate_chain_signature(&certificate_result(Some(metadata))),
        "subject=subject;issuer=issuer;serial=serial;not_before=start;not_after=end"
    );
    assert_eq!(
        certificate_chain_signature(&certificate_result(None)),
        "<empty>"
    );
}

#[test]
fn certificate_aggregation_selects_the_most_common_chain_and_rejects_all_failures() {
    let common = ScanResults {
        certificate_chain: Some(certificate_result(Some(CertificateInfo {
            fingerprint_sha256: Some("common".to_string()),
            ..Default::default()
        }))),
        ..Default::default()
    };
    let uncommon = ScanResults {
        certificate_chain: Some(certificate_result(Some(CertificateInfo {
            fingerprint_sha256: Some("uncommon".to_string()),
            ..Default::default()
        }))),
        ..Default::default()
    };
    let selected = select_common_certificate_chain(&[&common, &common, &uncommon]).unwrap();
    assert_eq!(
        selected.chain.certificates[0].fingerprint_sha256.as_deref(),
        Some("common")
    );
    assert!(select_common_certificate_chain(&[]).is_none());
    // A tie does not depend on hash order: the first signature wins.
    for _ in 0..32 {
        let tied = select_common_certificate_chain(&[&uncommon, &common]).unwrap();
        assert_eq!(
            tied.chain.certificates[0].fingerprint_sha256.as_deref(),
            Some("common")
        );
    }

    let failures = [(
        mx(10, "mx.example.com"),
        Err(TlsError::Other("failed".into())),
    )];
    assert!(MxTester::aggregate_scan_results_for_domain("example.com", 25, &failures).is_err());
}

#[test]
fn test_aggregate_scan_results_for_domain_is_conservative() {
    let supported = ProtocolTestResult {
        protocol: Protocol::TLS12,
        supported: true,
        inconclusive: false,
        preferred: false,
        ciphers_count: 0,
        handshake_time_ms: None,
        heartbeat_enabled: None,
        session_resumption_caching: None,
        session_resumption_tickets: None,
        secure_renegotiation: None,
    };
    let unsupported = ProtocolTestResult {
        supported: false,
        inconclusive: false,
        ..supported.clone()
    };

    let results: Vec<(MxRecord, Result<ScanResults>)> = vec![
        (
            mx(10, "mx1.example.com"),
            Ok(ScanResults {
                protocols: vec![supported],
                dh_group: Some(crate::protocols::intolerance::DhGroupSize::Measured { bits: 2048 }),
                ..Default::default()
            }),
        ),
        (
            mx(20, "mx2.example.com"),
            Ok(ScanResults {
                protocols: vec![unsupported],
                dh_group: Some(crate::protocols::intolerance::DhGroupSize::Measured { bits: 1024 }),
                ..Default::default()
            }),
        ),
    ];

    let aggregate =
        MxTester::aggregate_scan_results_for_domain("example.com", 25, &results).unwrap();

    assert_eq!(aggregate.target, "example.com:25");
    assert!(
        aggregate
            .protocols
            .iter()
            .any(|protocol| protocol.protocol == Protocol::TLS12 && !protocol.supported)
    );
    // The weakest MX host's DH group is kept (each host's own rating grades it).
    assert_eq!(
        aggregate.dh_group,
        Some(crate::protocols::intolerance::DhGroupSize::Measured { bits: 1024 })
    );
}

#[test]
fn test_aggregate_scan_results_normalizes_rooted_domain() {
    let results: Vec<(MxRecord, Result<ScanResults>)> =
        vec![(mx(10, "mx1.example.com"), Ok(ScanResults::default()))];

    let aggregate =
        MxTester::aggregate_scan_results_for_domain("example.com.", 25, &results).unwrap();

    assert_eq!(aggregate.target, "example.com:25");
}

#[test]
fn test_aggregate_scan_results_marks_vulnerabilities_inconclusive_when_mx_fails() {
    let results: Vec<(MxRecord, Result<ScanResults>)> = vec![
        (
            mx(10, "mx1.example.com"),
            Ok(ScanResults {
                vulnerabilities: vec![crate::vulnerabilities::VulnerabilityResult {
                    vuln_type: crate::vulnerabilities::VulnerabilityType::Heartbleed,
                    vulnerable: false,
                    not_executed: false,
                    inconclusive: false,
                    details: "not vulnerable".to_string(),
                    cve: None,
                    cwe: None,
                    severity: crate::vulnerabilities::Severity::High,
                }],
                ..Default::default()
            }),
        ),
        (
            mx(20, "mx2.example.com"),
            Err(TlsError::Other("connection failed".to_string())),
        ),
    ];

    let aggregate =
        MxTester::aggregate_scan_results_for_domain("example.com", 25, &results).unwrap();

    assert_eq!(aggregate.vulnerabilities.len(), 1);
    assert!(aggregate.vulnerabilities[0].inconclusive);
    assert!(
        aggregate.vulnerabilities[0]
            .details
            .contains("incomplete MX coverage")
    );
}

#[test]
fn test_aggregate_scan_results_names_the_mx_host_of_each_differing_verdict() {
    let verdict = |inconclusive: bool, details: &str| crate::vulnerabilities::VulnerabilityResult {
        vuln_type: crate::vulnerabilities::VulnerabilityType::Heartbleed,
        vulnerable: false,
        not_executed: false,
        inconclusive,
        details: details.to_string(),
        cve: None,
        cwe: None,
        severity: crate::vulnerabilities::Severity::Info,
    };
    let host = |name: &str, result: crate::vulnerabilities::VulnerabilityResult| {
        (
            mx(10, name),
            Ok(ScanResults {
                vulnerabilities: vec![result],
                ..Default::default()
            }),
        )
    };
    let results: Vec<(MxRecord, Result<ScanResults>)> = vec![
        host("mx1.example.com", verdict(false, "Not vulnerable")),
        host(
            "mx2.example.com",
            verdict(true, "Not run: the target stopped answering"),
        ),
    ];

    let aggregate =
        MxTester::aggregate_scan_results_for_domain("example.com", 25, &results).unwrap();

    assert_eq!(
        aggregate.vulnerabilities[0].details,
        "mx1.example.com: Not vulnerable; mx2.example.com: Not run: the target stopped answering"
    );
}

#[test]
fn a_host_whose_vulnerability_phase_did_not_run_leaves_the_checks_unsettled() {
    // Regression: a host that stopped answering before its vulnerability
    // phase reported no check at all, so the other host's negative verdicts
    // were the domain's, conclusive.
    let mut unrun = ScanResults::default();
    unrun.add_failed_phase(
        "Testing Vulnerabilities",
        "Not run: the target stopped answering during the scan",
    );
    let results: Vec<(MxRecord, Result<ScanResults>)> = vec![
        (
            mx(10, "mx1.example.com"),
            Ok(ScanResults {
                vulnerabilities: vec![crate::vulnerabilities::VulnerabilityResult {
                    vuln_type: crate::vulnerabilities::VulnerabilityType::Heartbleed,
                    vulnerable: false,
                    not_executed: false,
                    inconclusive: false,
                    details: "Not vulnerable".to_string(),
                    cve: None,
                    cwe: None,
                    severity: crate::vulnerabilities::Severity::Info,
                }],
                ..Default::default()
            }),
        ),
        (mx(20, "mx2.example.com"), Ok(unrun)),
    ];

    let aggregate =
        MxTester::aggregate_scan_results_for_domain("example.com", 25, &results).unwrap();

    assert_eq!(aggregate.vulnerabilities.len(), 1);
    let heartbleed = &aggregate.vulnerabilities[0];
    assert_eq!(
        heartbleed.status(),
        crate::vulnerabilities::FindingStatus::Inconclusive
    );
    assert_eq!(
        heartbleed.details,
        "mx1.example.com: Not vulnerable; mx2.example.com: Not run: the target stopped answering during the scan"
    );
}

#[test]
fn test_aggregate_scan_results_keeps_confirmed_vulnerabilities_when_mx_fails() {
    let confirmed = crate::vulnerabilities::VulnerabilityResult {
        vuln_type: crate::vulnerabilities::VulnerabilityType::Heartbleed,
        vulnerable: true,
        not_executed: false,
        inconclusive: false,
        details: "heartbeat leaked memory".to_string(),
        cve: None,
        cwe: None,
        severity: crate::vulnerabilities::Severity::Critical,
    };
    let results: Vec<(MxRecord, Result<ScanResults>)> = vec![
        (
            mx(10, "mx1.example.com"),
            Ok(ScanResults {
                vulnerabilities: vec![confirmed],
                ..Default::default()
            }),
        ),
        (
            mx(20, "mx2.example.com"),
            Err(TlsError::Other("connection failed".to_string())),
        ),
    ];

    let aggregate =
        MxTester::aggregate_scan_results_for_domain("example.com", 25, &results).unwrap();

    let heartbleed = &aggregate.vulnerabilities[0];
    assert!(heartbleed.vulnerable);
    assert!(!heartbleed.inconclusive);
    assert!(heartbleed.details.contains("incomplete MX coverage"));
}

fn rated_mx_host(protocols: &[(Protocol, bool)]) -> ScanResults {
    let protocols: Vec<ProtocolTestResult> = protocols
        .iter()
        .map(|(protocol, supported)| ProtocolTestResult {
            protocol: *protocol,
            supported: *supported,
            inconclusive: false,
            preferred: false,
            ciphers_count: 0,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        })
        .collect();
    let rating = crate::rating::RatingCalculator::calculate(
        &protocols,
        &std::collections::HashMap::new(),
        None,
        &[],
    );
    ScanResults {
        protocols,
        rating: Some(RatingResults {
            ssl_rating: Some(rating),
        }),
        ..Default::default()
    }
}

#[test]
fn test_aggregate_grade_is_no_better_than_the_weakest_mx_host() {
    // One MX host still accepts TLS 1.0: the protocol rows keep only what
    // every host accepts, but the domain's grade must not hide that host.
    let legacy = rated_mx_host(&[(Protocol::TLS10, true), (Protocol::TLS12, true)]);
    let modern = rated_mx_host(&[(Protocol::TLS10, false), (Protocol::TLS12, true)]);
    let legacy_rating = legacy.ssl_rating().unwrap().clone();
    assert!(
        crate::scanner::aggregation::grade_rank(legacy_rating.grade)
            < crate::scanner::aggregation::grade_rank(modern.ssl_rating().unwrap().grade),
        "fixture: the TLS 1.0 host grades worse"
    );
    let results: Vec<(MxRecord, Result<ScanResults>)> = vec![
        (mx(10, "mx1.example.com"), Ok(modern)),
        (mx(20, "mx2.example.com"), Ok(legacy)),
    ];

    let aggregate =
        MxTester::aggregate_scan_results_for_domain("example.com", 25, &results).unwrap();

    let rating = aggregate.ssl_rating().expect("aggregate is rated");
    assert_eq!(rating.grade, legacy_rating.grade, "{rating:?}");
    assert_eq!(rating.warnings, legacy_rating.warnings);
}

#[test]
fn test_aggregate_grade_ignores_an_unverified_mx_host() {
    // A host whose grade could not be assessed (rate limited, no
    // certificate) is not a weakness of the domain.
    let mut unassessed = rated_mx_host(&[(Protocol::TLS12, true)]);
    let rating = unassessed
        .rating
        .as_mut()
        .unwrap()
        .ssl_rating
        .as_mut()
        .unwrap();
    rating.grade = Grade::Unverified;
    rating.score = 0;
    let modern = rated_mx_host(&[(Protocol::TLS12, true)]);
    let expected = modern.ssl_rating().unwrap().grade;
    let results: Vec<(MxRecord, Result<ScanResults>)> = vec![
        (mx(10, "mx1.example.com"), Ok(unassessed)),
        (mx(20, "mx2.example.com"), Ok(modern)),
    ];

    let aggregate =
        MxTester::aggregate_scan_results_for_domain("example.com", 25, &results).unwrap();

    assert_eq!(aggregate.ssl_rating().unwrap().grade, expected);
}

#[test]
fn test_aggregate_scan_results_saturates_scan_time() {
    let results: Vec<(MxRecord, Result<ScanResults>)> = vec![
        (
            mx(10, "mx1.example.com"),
            Ok(ScanResults {
                scan_time_ms: u64::MAX,
                ..Default::default()
            }),
        ),
        (
            mx(20, "mx2.example.com"),
            Ok(ScanResults {
                scan_time_ms: 1,
                ..Default::default()
            }),
        ),
    ];

    let aggregate =
        MxTester::aggregate_scan_results_for_domain("example.com", 25, &results).unwrap();

    assert_eq!(aggregate.scan_time_ms, u64::MAX);
}

#[test]
fn test_aggregate_scan_results_warns_when_clean_mx_coverage_is_partial() {
    let results: Vec<(MxRecord, Result<ScanResults>)> = vec![
        (mx(10, "mx1.example.com"), Ok(ScanResults::default())),
        (
            mx(20, "mx2.example.com"),
            Err(TlsError::Other("connection failed".to_string())),
        ),
    ];

    let aggregate =
        MxTester::aggregate_scan_results_for_domain("example.com", 25, &results).unwrap();

    assert!(aggregate.vulnerabilities.is_empty());
    assert!(
        aggregate
            .scan_metadata
            .human_warnings
            .iter()
            .any(|warning| warning.contains("Incomplete MX coverage"))
    );
}

/// A host's own scan warnings (posteo.de's rate-limited MX hosts enumerate
/// no cipher suite) reach the aggregate the SARIF and JUnit reports are
/// built from, named after the host.
#[test]
fn aggregate_carries_each_hosts_scan_warnings() {
    let mut limited = ScanResults::default();
    limited.add_human_warning("TLS 1.2 cipher suites not enumerated: 311 cipher probe(s) failed");
    let results: Vec<(MxRecord, Result<ScanResults>)> = vec![
        (mx(10, "mx1.example.com"), Ok(limited)),
        (mx(20, "mx2.example.com"), Ok(ScanResults::default())),
    ];

    let aggregate =
        MxTester::aggregate_scan_results_for_domain("example.com", 25, &results).unwrap();

    assert_eq!(
        aggregate.scan_metadata.human_warnings,
        vec!["mx1.example.com: TLS 1.2 cipher suites not enumerated: 311 cipher probe(s) failed"]
    );
    assert!(!aggregate.has_failed_address());
}

/// A failed MX host and an unscanned address of a scanned host are failed
/// endpoints of the aggregate: the run exits 1 for them, so the SARIF and
/// JUnit reports built from it must not read as a complete scan.
#[test]
fn aggregate_records_failed_mx_hosts_and_unscanned_host_addresses() {
    let results: Vec<(MxRecord, Result<ScanResults>)> = vec![
        (
            mx(10, "mx1.example.com"),
            Ok(
                crate::scanner::test_support::multi_ip_scan_with_failed_addresses(&[(
                    "192.0.2.9",
                    "timed out",
                )]),
            ),
        ),
        (
            mx(20, "mx2.example.com"),
            Err(TlsError::Other("connection failed".to_string())),
        ),
    ];

    let aggregate =
        MxTester::aggregate_scan_results_for_domain("example.com", 25, &results).unwrap();

    assert_eq!(
        aggregate.scan_metadata.failed_mx_endpoints,
        vec![
            (
                "mx1.example.com (192.0.2.9)".to_string(),
                "timed out".to_string()
            ),
            (
                "mx2.example.com".to_string(),
                "connection failed".to_string()
            ),
        ]
    );
    assert!(aggregate.has_failed_address());
    assert!(aggregate.scan_metadata.human_warnings.contains(
        &"mx2.example.com: scan failed (connection failed); results cover the other MX hosts only"
            .to_string()
    ));
    // The failed address is reported once, as an MX endpoint.
    assert!(
        !aggregate
            .scan_metadata
            .human_warnings
            .iter()
            .any(|warning| warning.starts_with("mx1.example.com: 192.0.2.9")),
        "{:?}",
        aggregate.scan_metadata.human_warnings
    );
    let complete = vec![(mx(10, "mx1.example.com"), Ok(ScanResults::default()))];
    let aggregate =
        MxTester::aggregate_scan_results_for_domain("example.com", 25, &complete).unwrap();
    assert!(!aggregate.has_failed_address());
}

#[tokio::test]
async fn scan_mx_record_runs_a_valid_loopback_scan_request() {
    let request = ScanRequest {
        scan: crate::application::scan_request::ScanRequestScan {
            prefs: crate::application::scan_request::ScanRequestPrefs {
                probe_status: true,
                ..Default::default()
            },
            ..Default::default()
        },
        network: crate::application::scan_request::ScanRequestNetwork {
            allow_private: true,
            ..Default::default()
        },
        ..Default::default()
    };

    let result = MxTester::scan_mx_record(&request, &mx(10, "127.0.0.1")).await;

    assert!(result.is_ok(), "valid loopback scan failed: {result:?}");
}

#[test]
fn aggregate_scan_results_merges_vulnerabilities_and_preserves_existing_coverage_context() {
    use crate::vulnerabilities::{Severity, VulnerabilityResult, VulnerabilityType};

    let findings = vec![
        (
            mx(10, "mx1.example.com"),
            Ok(ScanResults {
                certificate_chain: Some(certificate_result(Some(CertificateInfo::default()))),
                vulnerabilities: vec![VulnerabilityResult {
                    vuln_type: VulnerabilityType::Heartbleed,
                    vulnerable: true,
                    not_executed: false,
                    inconclusive: false,
                    details: "first host is vulnerable".to_string(),
                    cve: None,
                    cwe: None,
                    severity: Severity::Medium,
                }],
                ..Default::default()
            }),
        ),
        (
            mx(20, "mx2.example.com"),
            Ok(ScanResults {
                vulnerabilities: vec![
                    VulnerabilityResult {
                        vuln_type: VulnerabilityType::Heartbleed,
                        vulnerable: true,
                        not_executed: false,
                        inconclusive: false,
                        details: "second host is vulnerable".to_string(),
                        cve: None,
                        cwe: None,
                        severity: Severity::High,
                    },
                    VulnerabilityResult {
                        vuln_type: VulnerabilityType::POODLE,
                        vulnerable: false,
                        not_executed: false,
                        inconclusive: false,
                        details: "incomplete MX coverage already recorded".to_string(),
                        cve: None,
                        cwe: None,
                        severity: Severity::Info,
                    },
                ],
                ..Default::default()
            }),
        ),
        (
            mx(30, "mx3.example.com"),
            Err(TlsError::Other("connection failed".to_string())),
        ),
    ];

    let aggregate =
        MxTester::aggregate_scan_results_for_domain("example.com", 25, &findings).unwrap();

    assert!(aggregate.certificate_chain.is_some());
    let heartbleed = aggregate
        .vulnerabilities
        .iter()
        .find(|finding| finding.vuln_type == VulnerabilityType::Heartbleed)
        .unwrap();
    assert!(heartbleed.vulnerable);
    // Confirmed on the scanned hosts: the failed host does not undo that.
    assert!(!heartbleed.inconclusive);
    assert!(heartbleed.details.contains("first host is vulnerable"));
    assert!(heartbleed.details.contains("second host is vulnerable"));

    let poodle = aggregate
        .vulnerabilities
        .iter()
        .find(|finding| finding.vuln_type == VulnerabilityType::POODLE)
        .unwrap();
    assert!(poodle.inconclusive);
    assert_eq!(poodle.details.matches("incomplete MX coverage").count(), 1);
}

#[test]
fn mx_scan_request_negotiates_smtp_starttls_on_port_25() {
    let record = mx(10, "mx.example.com");

    let request = MxTester::mx_scan_request(&ScanRequest::default(), &record);
    assert_eq!(request.target.as_deref(), Some("mx.example.com:25"));
    assert_eq!(
        request.starttls_protocol(),
        Some(crate::starttls::StarttlsProtocol::SMTP)
    );

    // An explicit STARTTLS choice from the caller is preserved.
    let mut lmtp = ScanRequest::default();
    lmtp.starttls.lmtp = true;
    let request = MxTester::mx_scan_request(&lmtp, &record);
    assert!(!request.starttls.smtp);
    assert_eq!(
        request.starttls_protocol(),
        Some(crate::starttls::StarttlsProtocol::LMTP)
    );
}

#[test]
fn mx_scan_request_uses_implicit_tls_on_port_465_and_starttls_elsewhere() {
    let record = mx(10, "mx.example.com");

    let mut smtps = ScanRequest {
        port: Some(465),
        ..Default::default()
    };
    smtps.scan.scope.all = true;
    let request = MxTester::mx_scan_request(&smtps, &record);
    assert_eq!(request.target.as_deref(), Some("mx.example.com:465"));
    assert!(!request.starttls.smtp);
    assert_eq!(request.starttls_protocol(), None);
    assert!(request.http.non_http_service);
    assert!(!request.should_run_http_headers_phase());
    let mut generic = request.clone();
    generic.http.non_http_service = false;
    assert!(generic.should_run_http_headers_phase());
    let mut forced = request.clone();
    forced.scan.prefs.headers = true;
    assert!(forced.should_run_http_headers_phase());

    let submission = ScanRequest {
        port: Some(587),
        ..Default::default()
    };
    let request = MxTester::mx_scan_request(&submission, &record);
    assert_eq!(request.target.as_deref(), Some("mx.example.com:587"));
    assert_eq!(
        request.starttls_protocol(),
        Some(crate::starttls::StarttlsProtocol::SMTP)
    );

    assert_eq!(MxTester::mx_port(None), 25);
    assert_eq!(MxTester::mx_port(Some(465)), 465);
}

#[test]
fn aggregate_target_reports_the_scanned_mx_port() {
    let results = vec![(
        mx(10, "mx.example.com"),
        Ok(ScanResults {
            target: "mx.example.com:465".to_string(),
            ..Default::default()
        }),
    )];

    let aggregate = MxTester::aggregate_scan_results_for_domain("example.com", 465, &results)
        .expect("one successful MX scan should aggregate");

    assert_eq!(aggregate.target, "example.com:465");
}

#[test]
fn test_aggregate_scan_results_keeps_weakest_mx_pqc_readiness() {
    let with_pqc = |score: u8, group: &str| ScanResults {
        advanced: Some(crate::scanner::AdvancedResults {
            // Built from JSON so optional sections added to the assessment default.
            pqc_readiness: Some(
                serde_json::from_value(serde_json::json!({
                    "score": score,
                    "level": "Partial",
                    "pq_safe_groups": [group],
                    "quantum_vulnerable_only": false,
                    "hndl_risk": true,
                    "recommendations": [],
                }))
                .expect("assessment JSON must deserialize"),
            ),
            ..Default::default()
        }),
        ..Default::default()
    };
    let results: Vec<(MxRecord, Result<ScanResults>)> = vec![
        (
            mx(10, "mx1.example.com"),
            Ok(with_pqc(50, "X25519MLKEM768")),
        ),
        (mx(20, "mx2.example.com"), Ok(with_pqc(10, "none"))),
    ];

    let aggregate =
        MxTester::aggregate_scan_results_for_domain("example.com", 25, &results).unwrap();
    let pqc = aggregate
        .advanced
        .and_then(|advanced| advanced.pqc_readiness)
        .expect("PQC readiness must survive MX aggregation");
    assert_eq!(pqc.score, 10);

    let bare: Vec<(MxRecord, Result<ScanResults>)> =
        vec![(mx(10, "mx1.example.com"), Ok(ScanResults::default()))];
    let aggregate = MxTester::aggregate_scan_results_for_domain("example.com", 25, &bare).unwrap();
    assert!(aggregate.advanced.is_none());
}

#[test]
fn test_aggregate_grade_is_unverified_when_no_mx_host_could_be_assessed() {
    // Every host's certificate fetch failed (e.g. SMTP 454 rate limiting):
    // each host is Unverified, so the domain has no letter grade either.
    let unassessed = || {
        let mut host = rated_mx_host(&[(Protocol::TLS12, true), (Protocol::TLS13, true)]);
        let rating = host.rating.as_mut().unwrap().ssl_rating.as_mut().unwrap();
        rating.grade = Grade::Unverified;
        rating.score = 0;
        host
    };
    let results: Vec<(MxRecord, Result<ScanResults>)> = vec![
        (mx(10, "mx1.example.com"), Ok(unassessed())),
        (mx(20, "mx2.example.com"), Ok(unassessed())),
    ];

    let aggregate =
        MxTester::aggregate_scan_results_for_domain("example.com", 25, &results).unwrap();

    let rating = aggregate.ssl_rating().expect("aggregate is rated");
    assert_eq!(rating.grade, Grade::Unverified, "{rating:?}");
    assert_eq!(rating.score, 0);
}

#[test]
fn test_aggregate_grade_follows_how_the_mx_hosts_were_graded() {
    // The hosts were graded with --no-check-certificate (trust ignored), so
    // their self-signed certificate does not turn the domain into T.
    let mut host = rated_mx_host(&[(Protocol::TLS12, true), (Protocol::TLS13, true)]);
    let expected = host.ssl_rating().unwrap().clone();
    host.certificate_chain = Some(crate::scanner::CertificateAnalysisResult {
        sct_delivery: None,
        chain: crate::certificates::parser::CertificateChain {
            certificates: Vec::new(),
            chain_length: 0,
            chain_size_bytes: 0,
        },
        validation: crate::certificates::validator::ValidationResult {
            verified_path: None,
            valid: false,
            not_expired: true,
            hostname_match: true,
            trust_chain_valid: false,
            signature_valid: true,
            trusted_ca: None,
            platform_trust: None,
            issues: Vec::new(),
        },
        revocation: None,
    });
    let results: Vec<(MxRecord, Result<ScanResults>)> = vec![(mx(10, "mx1.example.com"), Ok(host))];

    let aggregate =
        MxTester::aggregate_scan_results_for_domain("example.com", 25, &results).unwrap();

    let rating = aggregate.ssl_rating().expect("aggregate is rated");
    assert_eq!(rating.grade, expected.grade, "{rating:?}");
}

#[test]
fn test_aggregate_is_not_graded_when_the_mx_hosts_were_not() {
    // --disable-rating: no host carries a rating, so neither does the domain.
    let results: Vec<(MxRecord, Result<ScanResults>)> = vec![(
        mx(10, "mx1.example.com"),
        Ok(ScanResults {
            protocols: rated_mx_host(&[(Protocol::TLS12, true)]).protocols,
            ..Default::default()
        }),
    )];

    let aggregate =
        MxTester::aggregate_scan_results_for_domain("example.com", 25, &results).unwrap();

    assert!(aggregate.ssl_rating().is_none());
}

#[test]
fn aggregate_findings_judge_every_mx_host_certificate_protocol_and_cipher() {
    use crate::certificates::validator::{IssueSeverity, IssueType, ValidationIssue};
    use crate::ciphers::tester::{CipherCounts, CipherOrder, ProtocolCipherSummary};
    use crate::scanner::findings::configuration_findings;

    let chain = |fingerprint: &str, issue: Option<(IssueType, &str)>| {
        let mut analysis = certificate_result(Some(CertificateInfo {
            fingerprint_sha256: Some(fingerprint.to_string()),
            ..Default::default()
        }));
        if let Some((issue_type, description)) = issue {
            analysis.validation.valid = false;
            analysis.validation.issues = vec![ValidationIssue {
                severity: IssueSeverity::Critical,
                issue_type,
                description: description.to_string(),
            }];
        }
        analysis
    };
    let shared = chain("shared", None);
    let sslv3 = ProtocolTestResult {
        protocol: Protocol::SSLv3,
        supported: true,
        inconclusive: false,
        preferred: false,
        ciphers_count: 1,
        handshake_time_ms: None,
        heartbeat_enabled: None,
        session_resumption_caching: None,
        session_resumption_tickets: None,
        secure_renegotiation: None,
    };
    let rc4 = ProtocolCipherSummary {
        protocol: Protocol::TLS12,
        supported_ciphers: vec![crate::scanner::test_support::make_cipher(
            "RC4-SHA", 128, "RSA", "RC4",
        )],
        server_ordered: false,
        cipher_order: CipherOrder::default(),
        server_preference: Vec::new(),
        preferred_cipher: None,
        counts: CipherCounts::default(),
        avg_handshake_time_ms: None,
        failed_probes: 0,
    };
    // mx3 has two addresses; the one it did not display serves a
    // self-signed chain.
    let mut mx3 = crate::scanner::test_support::multi_ip_scan_with_failures(0);
    mx3.certificate_chain = Some(shared.clone());
    let other_address: std::net::IpAddr = "192.0.2.7".parse().unwrap();
    let address_rsa = crate::scanner::KeyTypeCertificateChain {
        key_type: "RSA".to_string(),
        analysis: chain("mx3-rsa", Some((IssueType::Expired, "RSA expired"))),
    };
    mx3.scan_metadata
        .multi_ip_report
        .as_mut()
        .unwrap()
        .per_ip_results
        .insert(
            other_address,
            crate::scanner::test_support::successful_ip_scan(
                other_address,
                ScanResults {
                    certificate_chain: Some(chain(
                        "self-signed",
                        Some((IssueType::SelfSigned, "Self-signed certificate")),
                    )),
                    additional_certificate_chains: vec![address_rsa.clone()],
                    ..Default::default()
                },
                0,
            ),
        );
    // The host's own chains are its addresses' union; findings name the
    // address that serves the chain.
    mx3.additional_certificate_chains = vec![address_rsa];
    let results: Vec<(MxRecord, Result<ScanResults>)> = vec![
        (
            mx(10, "mx1.example.com"),
            Ok(ScanResults {
                certificate_chain: Some(shared.clone()),
                additional_certificate_chains: vec![crate::scanner::KeyTypeCertificateChain {
                    key_type: "RSA".to_string(),
                    analysis: chain(
                        "rsa",
                        Some((IssueType::ShortKeyLength, "RSA key is 1024 bits")),
                    ),
                }],
                ..Default::default()
            }),
        ),
        (
            mx(20, "mx2.example.com"),
            Ok(ScanResults {
                certificate_chain: Some(chain(
                    "expired",
                    Some((IssueType::Expired, "Certificate expired")),
                )),
                protocols: vec![sslv3],
                ciphers: HashMap::from([(Protocol::TLS12, rc4)]),
                ..Default::default()
            }),
        ),
        (mx(30, "mx3.example.com"), Ok(mx3)),
        (
            mx(40, "mx4.example.com"),
            Err(TlsError::Other("connection refused".to_string())),
        ),
    ];

    let aggregate =
        MxTester::aggregate_scan_results_for_domain("example.com", 25, &results).unwrap();

    let findings: Vec<_> = configuration_findings(&aggregate)
        .into_iter()
        .map(|finding| (finding.rule_id, finding.message))
        .collect();
    // The chain most hosts serve is the aggregate's own; every other host
    // (and address) is named, never by a synthetic address.
    assert_eq!(
        findings,
        [
            (
                "CR-CERT-SHORT-KEY-001",
                "MX mx1.example.com RSA certificate: RSA key is 1024 bits".to_string()
            ),
            (
                "CR-CERT-EXPIRED-001",
                "MX mx2.example.com: Certificate expired".to_string()
            ),
            (
                "CR-CERT-EXPIRED-001",
                "MX mx3.example.com (192.0.2.7) RSA certificate: RSA expired".to_string()
            ),
            (
                "CR-CERT-SELF-SIGNED-001",
                "MX mx3.example.com (192.0.2.7): Self-signed certificate".to_string()
            ),
            (
                "CR-TLS-PROTOCOL-SSLV3-001",
                "SSLv3 is offered (deprecated)".to_string()
            ),
            (
                "CR-TLS-CIPHER-LOW-001",
                "LOW strength cipher suites (DES, RC2, RC4, under 128 bits) offered: RC4-SHA (TLS 1.2)"
                    .to_string()
            ),
        ]
    );
}

#[test]
fn test_aggregate_keeps_the_results_of_every_scanned_mx_host() {
    // Stored history keeps each host's own protocols, suites and grade, so
    // the aggregate carries every host that was scanned, in MX preference
    // order; a host that failed has nothing to keep.
    let legacy = rated_mx_host(&[(Protocol::TLS10, true), (Protocol::TLS12, true)]);
    let modern = rated_mx_host(&[(Protocol::TLS10, false), (Protocol::TLS12, true)]);
    let results: Vec<(MxRecord, Result<ScanResults>)> = vec![
        (mx(10, "mx1.example.com"), Ok(modern)),
        (
            mx(20, "mx2.example.com"),
            Err(crate::error::TlsError::Other(
                "connection refused".to_string(),
            )),
        ),
        (mx(30, "mx3.example.com"), Ok(legacy)),
    ];

    let aggregate =
        MxTester::aggregate_scan_results_for_domain("example.com", 25, &results).unwrap();

    let tls10 = |scan: &ScanResults| {
        scan.protocols
            .iter()
            .any(|result| result.protocol == Protocol::TLS10 && result.supported)
    };
    let hosts: Vec<(&str, bool)> = aggregate
        .scan_metadata
        .mx_hosts
        .iter()
        .map(|(host, scan)| (host.as_str(), tls10(scan)))
        .collect();
    assert_eq!(
        hosts,
        [("mx1.example.com", false), ("mx3.example.com", true)]
    );
}

#[test]
fn mx_summary_counts_hosts_scanned_with_gaps_as_incomplete() {
    colored::control::set_override(false);
    let mut partial = ScanResults::default();
    partial.add_failed_phase(
        "Analyzing Certificate",
        "Not run: the target stopped answering during the scan",
    );
    let results = vec![
        (mx(10, "mx1.example.com"), Ok(ScanResults::default())),
        (mx(20, "mx2.example.com"), Ok(partial)),
    ];

    let summary = MxTester::generate_mx_summary(&results);
    assert!(
        summary.contains("Successful: 2 | Failed: 0\n\nIncomplete: 1 (some addresses or phases could not be scanned)\n"),
        "{summary}"
    );
    let complete = MxTester::generate_mx_summary(&results[..1]);
    assert!(!complete.contains("Incomplete"), "{complete}");
}
