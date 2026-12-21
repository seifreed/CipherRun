// CAA (Certification Authority Authorization) DNS Records
// RFC 6844 - DNS Certification Authority Authorization

use crate::{Result, TlsError};
use serde::{Deserialize, Serialize};
use std::process::Command;
use std::str;
use std::time::Instant;

/// CAA Record check result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaaCheckResult {
    pub has_caa_records: bool,
    pub records: Vec<CaaRecord>,
    pub compliant: bool,
    pub issues: Vec<String>,
    pub recommendations: Vec<String>,
}

/// CAA Record entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaaRecord {
    pub flags: u8,
    pub tag: String,
    pub value: String,
}

/// CAA Record checker
pub struct CaaChecker {
    domain: String,
}

impl CaaChecker {
    pub fn new(domain: String) -> Self {
        Self { domain }
    }

    /// Check CAA records for the domain
    pub fn check(&self) -> Result<CaaCheckResult> {
        self.check_with(|| self.query_caa_records())
    }

    fn check_with(
        &self,
        query_records: impl FnOnce() -> Result<Vec<CaaRecord>>,
    ) -> Result<CaaCheckResult> {
        let started = Instant::now();
        crate::security::validate_hostname(&self.domain).map_err(|error| {
            crate::TlsError::InvalidInput {
                message: format!("Invalid CAA domain: {error}"),
            }
        })?;

        let mut result = CaaCheckResult {
            has_caa_records: false,
            records: Vec::new(),
            compliant: false,
            issues: Vec::new(),
            recommendations: Vec::new(),
        };

        let records = match query_records() {
            Ok(records) => records,
            Err(error) => {
                log_caa_check_failure(
                    &error,
                    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                );
                return Err(error);
            }
        };
        if records.is_empty() {
            Self::record_no_caa_records(&mut result);
        } else {
            result.has_caa_records = true;
            result.records = records;
            result.compliant = true;

            // Analyze CAA records
            self.analyze_caa_records(&mut result);
        }

        let outcome = if result.has_caa_records {
            "records_found"
        } else {
            "no_records"
        };
        #[rustfmt::skip]
        tracing::debug!(event_name = "certificate.caa.check.completed", duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), record_count = result.records.len(), outcome, "CAA check completed");
        Ok(result)
    }

    fn record_no_caa_records(result: &mut CaaCheckResult) {
        result.has_caa_records = false;
        result.issues.push(
            "No CAA records found - any CA can issue certificates for this domain".to_string(),
        );
        result
            .recommendations
            .push("Add CAA records to restrict which CAs can issue certificates".to_string());
        result
            .recommendations
            .push("Example: example.com. IN CAA 0 issue \"letsencrypt.org\"".to_string());
    }

    /// Query CAA records via dig
    fn query_caa_records(&self) -> Result<Vec<CaaRecord>> {
        self.query_caa_records_with(|program, args| {
            let output = Command::new(program).args(args).output()?;
            Ok((output.status.success(), output.stdout))
        })
    }

    fn query_caa_records_with(
        &self,
        mut run: impl FnMut(&str, &[&str]) -> std::io::Result<(bool, Vec<u8>)>,
    ) -> Result<Vec<CaaRecord>> {
        // Try dig first
        let output = run("dig", &["+short", "CAA", &self.domain]);

        if let Ok((true, stdout)) = &output {
            return self.parse_dig_caa_output(stdout);
        }

        let reason_code = match &output {
            Ok(_) => "nonzero_exit",
            Err(_) => "command_unavailable",
        };
        #[rustfmt::skip]
        tracing::debug!(event_name = "dns.caa.lookup.fallback", from_resolver = "dig", to_resolver = "host", reason_code, "Falling back to alternate CAA resolver");

        // Fallback to host command
        let (success, stdout) = run("host", &["-t", "CAA", &self.domain])?;

        if success {
            return self.parse_host_caa_output(&stdout);
        }

        Err(crate::TlsError::Other(format!(
            "CAA lookup failed for {}",
            self.domain
        )))
    }

    /// Parse dig CAA output
    fn parse_dig_caa_output(&self, output: &[u8]) -> Result<Vec<CaaRecord>> {
        let output_str = str::from_utf8(output)?;
        let mut records = Vec::new();

        for line in output_str.lines() {
            if line.trim().is_empty() {
                continue;
            }

            records.push(Self::parse_caa_record_fields(line)?);
        }

        Ok(records)
    }

    /// Parse host CAA output
    fn parse_host_caa_output(&self, output: &[u8]) -> Result<Vec<CaaRecord>> {
        let output_str = str::from_utf8(output)?;
        let mut records = Vec::new();

        for line in output_str.lines() {
            if let Some(record_part) = Self::split_after_case_insensitive(line, "has CAA record") {
                records.push(Self::parse_caa_record_fields(record_part)?);
            }
        }

        Ok(records)
    }

    fn parse_caa_record_fields(record: &str) -> Result<CaaRecord> {
        let mut parts = record.split_whitespace();
        let flags = parts
            .next()
            .ok_or_else(|| Self::parse_error("CAA record missing flags"))?
            .parse::<u8>()
            .map_err(|_| Self::parse_error("CAA record has invalid flags"))?;
        let tag = parts
            .next()
            .ok_or_else(|| Self::parse_error("CAA record missing tag"))?
            .to_ascii_lowercase();
        let value = parts.collect::<Vec<_>>().join(" ");

        if value.is_empty() {
            return Err(Self::parse_error("CAA record missing value"));
        }

        Ok(CaaRecord {
            flags,
            tag,
            value: Self::normalize_caa_value(&value),
        })
    }

    fn parse_error(message: &str) -> crate::TlsError {
        crate::TlsError::ParseError {
            message: message.to_string(),
        }
    }

    fn normalize_caa_value(value: &str) -> String {
        value.trim().trim_matches('"').to_string()
    }

    fn split_after_case_insensitive<'a>(line: &'a str, marker: &str) -> Option<&'a str> {
        let line_lower = line.to_ascii_lowercase();
        let marker_lower = marker.to_ascii_lowercase();
        let index = line_lower.find(&marker_lower)?;
        line.get(index + marker.len()..)
    }

    /// Analyze CAA records for security issues
    fn analyze_caa_records(&self, result: &mut CaaCheckResult) {
        let mut has_issue = false;
        let mut has_issuewild = false;
        let mut has_iodef = false;

        for record in &result.records {
            match record.tag.to_ascii_lowercase().as_str() {
                "issue" => {
                    has_issue = true;
                    if record.value.trim() == ";" {
                        result.issues.push(
                            "CAA record explicitly forbids ALL certificate issuance".to_string(),
                        );
                    }
                }
                "issuewild" => {
                    has_issuewild = true;
                }
                "iodef" => {
                    has_iodef = true;
                }
                _ => {
                    result
                        .issues
                        .push(format!("Unknown CAA tag: {}", record.tag));
                }
            }
        }

        if !has_issue && !has_issuewild {
            result.issues.push(
                "No 'issue' or 'issuewild' CAA records - configuration may not be effective"
                    .to_string(),
            );
        }

        if !has_issuewild {
            result.recommendations.push(
                "Consider adding 'issuewild' CAA record to control wildcard certificate issuance"
                    .to_string(),
            );
        }

        if !has_iodef {
            result.recommendations.push(
                "Consider adding 'iodef' CAA record to receive notifications of unauthorized issuance attempts".to_string()
            );
        }

        // Check for common CAs
        let common_cas = vec![
            "letsencrypt.org",
            "digicert.com",
            "globalsign.com",
            "sectigo.com",
        ];
        let mut recognized_cas = Vec::new();

        for record in &result.records {
            let value = record.value.to_ascii_lowercase();
            for ca in &common_cas {
                if value.contains(ca) {
                    recognized_cas.push(*ca);
                }
            }
        }

        if !recognized_cas.is_empty() {
            result
                .recommendations
                .push(format!("Authorized CAs: {}", recognized_cas.join(", ")));
        }

        result.compliant = result.issues.is_empty();
    }
}

fn log_caa_check_failure(error: &TlsError, duration_ms: u64) {
    #[rustfmt::skip]
    tracing::warn!(event_name = "certificate.caa.check.failed", operation = "query_caa_records", error_type = "dns_lookup", error_code = error.observability_code(), duration_ms, outcome = "failed", "CAA lookup failed");
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Write,
        sync::{Arc, Mutex},
    };
    use tracing_subscriber::fmt::MakeWriter;

    #[cfg(unix)]
    #[test]
    fn caa_command_runner_child() {
        let mode = std::env::var("CIPHERRUN_CAA_COMMAND_CHILD").unwrap_or_default();
        if mode.is_empty() {
            return;
        }

        let checker = CaaChecker::new("example.com".to_string());
        if mode == "error" {
            assert!(matches!(
                checker.query_caa_records(),
                Err(TlsError::IoError { .. })
            ));
        } else {
            let result = checker
                .check()
                .expect("temporary dig command should return a valid CAA record");
            assert!(result.compliant);
            assert_eq!(result.records.len(), 1);
            assert_eq!(result.records[0].value, "letsencrypt.org");
        }
    }

    #[cfg(unix)]
    #[test]
    fn caa_command_runner_executes_dig_from_process_path() -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir()?;
        let dig = directory.path().join("dig");
        std::fs::write(
            &dig,
            "#!/bin/sh\nprintf '%s\\n' '0 issue \"letsencrypt.org\"'\n",
        )?;
        std::fs::set_permissions(&dig, std::fs::Permissions::from_mode(0o755))?;

        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "certificates::caa::tests::caa_command_runner_child",
                "--nocapture",
            ])
            .env("PATH", directory.path())
            .env("CIPHERRUN_CAA_COMMAND_CHILD", "1")
            .output()?;

        assert!(
            output.status.success(),
            "child test failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        std::fs::remove_file(dig)?;
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "certificates::caa::tests::caa_command_runner_child",
                "--nocapture",
            ])
            .env("PATH", directory.path())
            .env("CIPHERRUN_CAA_COMMAND_CHILD", "error")
            .output()?;
        assert!(
            output.status.success(),
            "child error-path test failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    #[derive(Clone)]
    struct CapturedOutput(Arc<Mutex<Vec<u8>>>);

    struct CapturedWriter(Arc<Mutex<Vec<u8>>>);

    impl<'a> MakeWriter<'a> for CapturedOutput {
        type Writer = CapturedWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CapturedWriter(self.0.clone())
        }
    }

    impl Write for CapturedWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn caa_lookup_failure_is_structured_and_redacted() {
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(output.clone())
            .finish();
        let checker = CaaChecker::new("example.com".to_string());
        crate::test_tracing::with_subscriber(subscriber, || {
            let error = checker
                .check_with(|| {
                    Err(TlsError::HttpError {
                        status: 0,
                        details: "private resolver detail".to_string(),
                    })
                })
                .expect_err("query failure should be propagated");
            assert!(error.to_string().contains("private resolver detail"));
        });

        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(event["level"], "WARN");
        assert_eq!(
            event["fields"]["event_name"],
            "certificate.caa.check.failed"
        );
        assert_eq!(event["fields"]["operation"], "query_caa_records");
        assert_eq!(event["fields"]["error_type"], "dns_lookup");
        assert_eq!(event["fields"]["error_code"], "http_error");
        assert!(event["fields"]["duration_ms"].is_number());
        assert!(!output.contains("private resolver detail"));
    }

    #[test]
    fn successful_caa_check_emits_structured_completion_event() {
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(output.clone())
            .finish();
        let checker = CaaChecker::new("example.com".to_string());

        crate::test_tracing::with_subscriber(subscriber, || {
            let result = checker
                .check_with(|| Ok(Vec::new()))
                .expect("an empty successful lookup should complete");
            assert!(!result.has_caa_records);
        });

        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(event["level"], "DEBUG");
        assert_eq!(
            event["fields"]["event_name"],
            "certificate.caa.check.completed"
        );
        assert_eq!(event["fields"]["record_count"], 0);
        assert_eq!(event["fields"]["outcome"], "no_records");
        assert!(event["fields"]["duration_ms"].is_number());
    }

    #[test]
    fn test_caa_checker_creation() {
        let checker = CaaChecker::new("example.com".to_string());
        assert_eq!(checker.domain, "example.com");
    }

    #[test]
    fn test_caa_record() {
        let record = CaaRecord {
            flags: 0,
            tag: "issue".to_string(),
            value: "letsencrypt.org".to_string(),
        };

        assert_eq!(record.flags, 0);
        assert_eq!(record.tag, "issue");
    }

    #[test]
    fn test_check_propagates_caa_query_errors() {
        let checker = CaaChecker::new("bad\0domain".to_string());

        checker
            .check()
            .expect_err("CAA query errors should not be hidden in result issues");
    }

    #[test]
    fn test_check_rejects_invalid_domain_before_lookup() {
        let checker = CaaChecker::new("example.com/path".to_string());

        let err = checker
            .check()
            .expect_err("invalid CAA domain should fail before lookup");
        assert!(err.to_string().contains("Invalid CAA domain"));
    }

    #[test]
    fn test_check_with_reports_empty_and_authorized_records() {
        let checker = CaaChecker::new("example.com".to_string());
        let empty = checker
            .check_with(|| Ok(Vec::new()))
            .expect("empty lookup result should be processed");
        assert!(!empty.has_caa_records);
        assert!(!empty.compliant);
        assert_eq!(empty.issues.len(), 1);
        assert_eq!(empty.recommendations.len(), 2);

        let records = checker
            .check_with(|| {
                Ok(vec![
                    CaaRecord {
                        flags: 0,
                        tag: "issue".to_string(),
                        value: "letsencrypt.org".to_string(),
                    },
                    CaaRecord {
                        flags: 0,
                        tag: "issuewild".to_string(),
                        value: "letsencrypt.org".to_string(),
                    },
                    CaaRecord {
                        flags: 0,
                        tag: "iodef".to_string(),
                        value: "mailto:security@example.com".to_string(),
                    },
                ])
            })
            .expect("record lookup should be processed");
        assert!(records.has_caa_records);
        assert!(records.compliant);
        assert_eq!(records.records.len(), 3);
        assert_eq!(records.issues, Vec::<String>::new());
        assert!(records.recommendations[0].contains("Authorized CAs"));
    }

    #[test]
    fn test_query_caa_records_uses_dig_then_host_and_propagates_failures() {
        let checker = CaaChecker::new("example.com".to_string());
        let mut output = Some(Ok((false, Vec::new())));
        let records = checker
            .query_caa_records_with(|program, args| {
                if program == "dig" {
                    assert_eq!(args, ["+short", "CAA", "example.com"]);
                    output.take().unwrap()
                } else {
                    assert_eq!(program, "host");
                    assert_eq!(args, ["-t", "CAA", "example.com"]);
                    Ok((
                        true,
                        b"example.com has CAA record 0 issue \"letsencrypt.org\"".to_vec(),
                    ))
                }
            })
            .expect("host fallback should parse CAA records");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].value, "letsencrypt.org");

        let records = checker
            .query_caa_records_with(|program, _| {
                assert_eq!(program, "dig");
                Ok((true, b"0 issue \"digicert.com\"".to_vec()))
            })
            .expect("successful dig output should be used directly");
        assert_eq!(records[0].value, "digicert.com");

        let error = checker
            .query_caa_records_with(|program, _| {
                if program == "dig" {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "dig missing",
                    ))
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "host missing",
                    ))
                }
            })
            .expect_err("unavailable fallback command should propagate its IO error");
        assert!(error.to_string().contains("host missing"));

        let error = checker
            .query_caa_records_with(|_, _| Ok((false, Vec::new())))
            .expect_err("nonzero resolver exit should become a lookup error");
        assert!(error.to_string().contains("CAA lookup failed"));
    }

    #[test]
    fn test_parse_dig_caa_output() {
        let checker = CaaChecker::new("example.com".to_string());
        let output = b"\n  \n0 issue \"letsencrypt.org\"\n128 issuewild \"ca.example.com\"";
        let records = checker
            .parse_dig_caa_output(output)
            .expect("parse should succeed");

        assert_eq!(records.len(), 2);
        assert_eq!(records[0].flags, 0);
        assert_eq!(records[0].tag, "issue");
        assert_eq!(records[0].value, "letsencrypt.org");
        assert_eq!(records[1].flags, 128);
        assert_eq!(records[1].tag, "issuewild");
    }

    #[test]
    fn test_parse_dig_caa_output_normalizes_tags() {
        let checker = CaaChecker::new("example.com".to_string());
        let output = b"0 ISSUE \"LetsEncrypt.org\"";
        let records = checker
            .parse_dig_caa_output(output)
            .expect("parse should succeed");

        assert_eq!(records.len(), 1);
        assert_eq!(records[0].tag, "issue");
        assert_eq!(records[0].value, "LetsEncrypt.org");
    }

    #[test]
    fn test_parse_dig_caa_output_rejects_invalid_lines() {
        let checker = CaaChecker::new("example.com".to_string());
        let output = b"bad line\n0 issue \"letsencrypt.org\"";
        let err = checker
            .parse_dig_caa_output(output)
            .expect_err("invalid CAA output should fail");
        assert!(err.to_string().contains("invalid flags"));
    }

    #[test]
    fn test_parse_dig_caa_output_empty_means_no_records() {
        let checker = CaaChecker::new("example.com".to_string());
        let records = checker
            .parse_dig_caa_output(b"")
            .expect("empty successful dig output should parse");

        assert!(records.is_empty());
    }

    #[test]
    fn test_parse_dig_caa_output_rejects_short_records() {
        let checker = CaaChecker::new("example.com".to_string());
        let output = b"0\n0 issue\n0 issue \"letsencrypt.org\"";
        let err = checker
            .parse_dig_caa_output(output)
            .expect_err("short CAA output should fail");
        assert!(err.to_string().contains("missing tag"));
    }

    #[test]
    fn test_caa_parsers_reject_invalid_encoding_and_missing_record_fields() {
        for (record, expected) in [
            ("", "missing flags"),
            ("invalid issue ca.example", "invalid flags"),
            ("0", "missing tag"),
            ("0 issue", "missing value"),
        ] {
            let error = CaaChecker::parse_caa_record_fields(record)
                .expect_err("incomplete CAA record should be rejected");
            assert!(error.to_string().contains(expected));
        }

        let checker = CaaChecker::new("example.com".to_string());
        assert!(checker.parse_dig_caa_output(&[0xff]).is_err());
        assert!(checker.parse_host_caa_output(&[0xff]).is_err());
        assert!(
            checker
                .parse_host_caa_output(b"example.com has A record 192.0.2.1")
                .expect("non-CAA host output should be ignored")
                .is_empty()
        );
    }

    #[test]
    fn test_parse_host_caa_output() {
        let checker = CaaChecker::new("example.com".to_string());
        let output = b"example.com has CAA record 0 iodef \"mailto:security@example.com\"";
        let records = checker
            .parse_host_caa_output(output)
            .expect("parse should succeed");

        assert_eq!(records.len(), 1);
        assert_eq!(records[0].tag, "iodef");
        assert_eq!(records[0].value, "mailto:security@example.com");
    }

    #[test]
    fn test_parse_host_caa_output_is_case_insensitive() {
        let checker = CaaChecker::new("example.com".to_string());
        let output = b"example.com HAS CAA RECORD 0 ISSUEWILD \"Ca.Example.com\"";
        let records = checker
            .parse_host_caa_output(output)
            .expect("parse should succeed");

        assert_eq!(records.len(), 1);
        assert_eq!(records[0].tag, "issuewild");
        assert_eq!(records[0].value, "Ca.Example.com");
    }

    #[test]
    fn test_analyze_caa_records_flags_and_unknown_tags() {
        let checker = CaaChecker::new("example.com".to_string());
        let mut result = CaaCheckResult {
            has_caa_records: true,
            records: vec![
                CaaRecord {
                    flags: 0,
                    tag: "issue".to_string(),
                    value: ";".to_string(),
                },
                CaaRecord {
                    flags: 0,
                    tag: "unknown".to_string(),
                    value: "x".to_string(),
                },
            ],
            compliant: true,
            issues: Vec::new(),
            recommendations: Vec::new(),
        };

        checker.analyze_caa_records(&mut result);

        assert!(
            result
                .issues
                .iter()
                .any(|issue| issue.contains("forbids ALL"))
        );
        assert!(
            result
                .issues
                .iter()
                .any(|issue| issue.contains("Unknown CAA tag"))
        );
        assert!(
            result
                .recommendations
                .iter()
                .any(|rec| rec.contains("issuewild"))
        );
        assert!(!result.compliant);
    }

    #[test]
    fn test_analyze_caa_records_treats_tags_and_ca_domains_case_insensitively() {
        let checker = CaaChecker::new("example.com".to_string());
        let mut result = CaaCheckResult {
            has_caa_records: true,
            records: vec![
                CaaRecord {
                    flags: 0,
                    tag: "ISSUE".to_string(),
                    value: "LetsEncrypt.org".to_string(),
                },
                CaaRecord {
                    flags: 0,
                    tag: "IODEF".to_string(),
                    value: "mailto:security@example.com".to_string(),
                },
            ],
            compliant: true,
            issues: Vec::new(),
            recommendations: Vec::new(),
        };

        checker.analyze_caa_records(&mut result);

        assert!(
            !result
                .issues
                .iter()
                .any(|issue| issue.contains("Unknown CAA tag"))
        );
        assert!(
            !result
                .issues
                .iter()
                .any(|issue| issue.contains("No 'issue'"))
        );
        assert!(
            result
                .recommendations
                .iter()
                .any(|rec| rec.contains("Authorized CAs: letsencrypt.org"))
        );
    }

    #[test]
    fn test_analyze_caa_records_recommends_issuewild_when_missing() {
        let checker = CaaChecker::new("example.com".to_string());
        let mut result = CaaCheckResult {
            has_caa_records: true,
            records: vec![CaaRecord {
                flags: 0,
                tag: "issue".to_string(),
                value: "letsencrypt.org".to_string(),
            }],
            compliant: true,
            issues: Vec::new(),
            recommendations: Vec::new(),
        };

        checker.analyze_caa_records(&mut result);
        assert!(
            result
                .recommendations
                .iter()
                .any(|rec| rec.contains("issuewild"))
        );
    }

    #[test]
    fn test_analyze_caa_records_without_issuers_reports_ineffective_configuration() {
        let checker = CaaChecker::new("example.com".to_string());
        let mut result = CaaCheckResult {
            has_caa_records: true,
            records: vec![CaaRecord {
                flags: 0,
                tag: "iodef".to_string(),
                value: "mailto:security@example.com".to_string(),
            }],
            compliant: true,
            issues: Vec::new(),
            recommendations: Vec::new(),
        };

        checker.analyze_caa_records(&mut result);

        assert!(
            result
                .issues
                .iter()
                .any(|issue| issue.contains("No 'issue' or 'issuewild'"))
        );
        assert!(!result.compliant);
    }

    #[test]
    fn test_check_reports_no_records_for_empty_successful_lookup() {
        let mut result = CaaCheckResult {
            has_caa_records: true,
            records: Vec::new(),
            compliant: false,
            issues: Vec::new(),
            recommendations: Vec::new(),
        };

        CaaChecker::record_no_caa_records(&mut result);

        assert!(
            result
                .issues
                .iter()
                .any(|issue| issue.contains("No CAA records found"))
        );
        assert!(!result.has_caa_records);
    }

    /// One closure type per generic helper so a single instantiation of
    /// `check_with` covers every outcome.
    fn check_scripted(domain: &str, outcome: Result<Vec<CaaRecord>>) -> Result<CaaCheckResult> {
        CaaChecker::new(domain.to_string()).check_with(move || outcome)
    }

    #[test]
    fn scripted_check_covers_invalid_domain_failure_empty_and_records() {
        let invalid = check_scripted("example.com/path", Ok(Vec::new()))
            .expect_err("invalid domain is rejected");
        assert!(invalid.to_string().contains("Invalid CAA domain"));

        let failure = check_scripted(
            "example.com",
            Err(TlsError::Other("lookup failed".to_string())),
        )
        .expect_err("lookup failure propagates");
        assert!(failure.to_string().contains("lookup failed"));

        let empty = check_scripted("example.com", Ok(Vec::new())).expect("empty records");
        assert!(!empty.has_caa_records);

        let found = check_scripted(
            "example.com",
            Ok(vec![CaaRecord {
                flags: 0,
                tag: "issue".to_string(),
                value: "letsencrypt.org".to_string(),
            }]),
        )
        .expect("records found");
        assert!(found.has_caa_records);
        assert!(found.compliant);
    }

    type ScriptedRun = std::io::Result<(bool, Vec<u8>)>;

    fn query_scripted(responses: Vec<ScriptedRun>) -> Result<Vec<CaaRecord>> {
        let mut responses = std::collections::VecDeque::from(responses);
        CaaChecker::new("example.com".to_string()).query_caa_records_with(move |_program, _args| {
            responses
                .pop_front()
                .expect("a scripted response for each resolver invocation")
        })
    }

    #[test]
    fn scripted_query_covers_dig_host_fallback_and_failures() {
        let dig = query_scripted(vec![Ok((true, b"0 issue \"letsencrypt.org\"\n".to_vec()))])
            .expect("dig output parses");
        assert_eq!(dig.len(), 1);

        let host = query_scripted(vec![
            Ok((false, Vec::new())),
            Ok((
                true,
                b"example.com has CAA record 0 issue \"letsencrypt.org\"\n".to_vec(),
            )),
        ])
        .expect("host fallback parses");
        assert_eq!(host.len(), 1);

        let unavailable = query_scripted(vec![
            Err(std::io::Error::other("dig missing")),
            Err(std::io::Error::other("host missing")),
        ])
        .expect_err("missing resolvers fail");
        assert!(unavailable.to_string().contains("host missing"));

        let failed = query_scripted(vec![Ok((false, Vec::new())), Ok((false, Vec::new()))])
            .expect_err("both resolvers failing is an error");
        assert!(
            failed
                .to_string()
                .contains("CAA lookup failed for example.com")
        );
    }
}
