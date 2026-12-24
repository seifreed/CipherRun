use super::{Command, CommandExit};
use crate::output::schema::CipherRunSchema;
use crate::scanner::ScanResults;
use crate::scanner::diff::ScanDiff;
use crate::scanner::diff::mx::{MxScan, MxScanDiff};
use crate::{Result, TlsError};
use async_trait::async_trait;
use std::path::{Path, PathBuf};

const MAX_SCAN_RESULT_BYTES: u64 = 64 * 1024 * 1024;

pub struct ScanDiffCommand {
    previous: PathBuf,
    current: PathBuf,
    json: bool,
}

impl ScanDiffCommand {
    pub fn new(previous: PathBuf, current: PathBuf, json: bool) -> Self {
        Self {
            previous,
            current,
            json,
        }
    }

    /// A single-target scan result; a `--mx` result is refused, since it
    /// compares only with another `--mx` result.
    pub(crate) fn read_scan(path: &Path) -> Result<ScanResults> {
        match Self::read_document(path)? {
            ScanDocument::Scan(scan) => Ok(*scan),
            ScanDocument::Mx(_) => Err(TlsError::InvalidInput {
                message: format!(
                    "{} is a --mx result: compare it with another --mx result (cipherrun diff, or --baseline with --mx)",
                    path.display()
                ),
            }),
        }
    }

    /// A `--mx` result, for `--mx --baseline`.
    pub(crate) fn read_mx_scan(path: &Path) -> Result<MxScan> {
        match Self::read_document(path)? {
            ScanDocument::Mx(scan) => Ok(*scan),
            ScanDocument::Scan(_) => Err(TlsError::InvalidInput {
                message: format!(
                    "{} is a single-target scan result: --mx --baseline needs a --mx JSON result",
                    path.display()
                ),
            }),
        }
    }

    /// A scan result or a `--mx` result (`scan_type` `mx_records`), each
    /// validated against its schema.
    fn read_document(path: &Path) -> Result<ScanDocument> {
        let size = std::fs::metadata(path)
            .map_err(|source| TlsError::file(path, source))?
            .len();
        if size > MAX_SCAN_RESULT_BYTES {
            return Err(TlsError::InvalidInput {
                message: format!(
                    "Scan result {} is too large: {} bytes (max {})",
                    path.display(),
                    size,
                    MAX_SCAN_RESULT_BYTES
                ),
            });
        }
        let contents =
            std::fs::read_to_string(path).map_err(|source| TlsError::file(path, source))?;
        let value: serde_json::Value =
            serde_json::from_str(&contents).map_err(|error| TlsError::InvalidInput {
                message: format!("Scan result {} is not valid JSON: {error}", path.display()),
            })?;
        let invalid = |kind: &str, errors: Vec<String>| TlsError::InvalidInput {
            message: format!(
                "Invalid CipherRun {kind} {}: {}",
                path.display(),
                errors.join("; ")
            ),
        };
        if value.get("scan_type").and_then(serde_json::Value::as_str) == Some("mx_records") {
            CipherRunSchema::validate_mx_collection(&value)
                .map_err(|errors| invalid("--mx result", errors))?;
            return Ok(ScanDocument::Mx(Box::new(serde_json::from_value(value)?)));
        }
        CipherRunSchema::validate(&value).map_err(|errors| invalid("scan result", errors))?;
        Ok(ScanDocument::Scan(Box::new(serde_json::from_value(value)?)))
    }
}

/// A `diff` input: a single-target scan or a `--mx` result.
enum ScanDocument {
    Scan(Box<ScanResults>),
    Mx(Box<MxScan>),
}

#[async_trait]
impl Command for ScanDiffCommand {
    async fn execute(&self) -> Result<CommandExit> {
        let previous = Self::read_document(&self.previous)?;
        let current = Self::read_document(&self.current)?;
        let (rendered, has_changes) = match (previous, current) {
            (ScanDocument::Scan(previous), ScanDocument::Scan(current)) => {
                let diff = ScanDiff::compare(&previous, &current)?;
                let rendered = if self.json {
                    serde_json::to_string_pretty(&diff)?
                } else {
                    diff.to_terminal()
                };
                (rendered, diff.has_changes())
            }
            (ScanDocument::Mx(previous), ScanDocument::Mx(current)) => {
                let diff = MxScanDiff::compare(&previous, &current)?;
                let rendered = if self.json {
                    serde_json::to_string_pretty(&diff)?
                } else {
                    diff.to_terminal()
                };
                (rendered, diff.has_changes())
            }
            _ => {
                return Err(TlsError::InvalidInput {
                    message: format!(
                        "Cannot compare a --mx result with a single-target scan: '{}' and '{}'",
                        self.previous.display(),
                        self.current.display()
                    ),
                });
            }
        };
        println!("{rendered}");

        if has_changes {
            Ok(CommandExit::drift_failure())
        } else {
            Ok(CommandExit::success())
        }
    }

    fn name(&self) -> &'static str {
        "ScanDiffCommand"
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::{Protocol, ProtocolTestResult};
    use tempfile::tempdir;

    #[test]
    fn reads_versioned_scan_fixture() {
        let scan = ScanDiffCommand::read_scan(Path::new(
            "fixtures/scan-results/1.1-potential-exposure.json",
        ))
        .unwrap();
        assert_eq!(scan.scan_metadata.schema_version, "1.1");
    }

    #[test]
    fn scan_diff_command_has_stable_name() {
        let command = ScanDiffCommand::new("previous.json".into(), "current.json".into(), false);
        assert_eq!(command.name(), "ScanDiffCommand");
    }

    #[test]
    fn rejects_scan_json_that_does_not_match_the_schema() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("invalid-schema.json");
        std::fs::write(&path, "{}").unwrap();

        let error = ScanDiffCommand::read_scan(&path).unwrap_err();
        assert!(error.to_string().contains("Invalid CipherRun scan result"));
    }

    #[test]
    fn malformed_json_errors_name_the_scan_file() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("truncated-baseline.json");
        std::fs::write(&path, "{\"scan_metadata\":").unwrap();

        let error = ScanDiffCommand::read_scan(&path).unwrap_err();
        assert!(matches!(error, TlsError::InvalidInput { .. }));
        let message = error.to_string();
        assert!(message.contains("truncated-baseline.json"), "{message}");
        assert!(message.contains("not valid JSON"), "{message}");
    }

    #[test]
    fn read_errors_name_the_scan_file() {
        let directory = tempdir().unwrap();
        let missing = directory.path().join("missing-baseline.json");
        let error = ScanDiffCommand::read_scan(&missing).unwrap_err();
        assert!(matches!(error, TlsError::FileSystemError { .. }));
        assert!(error.to_string().contains("missing-baseline.json"));

        let binary = directory.path().join("binary-baseline.json");
        std::fs::write(&binary, [0xff, 0xfe]).unwrap();
        let error = ScanDiffCommand::read_scan(&binary).unwrap_err();
        assert!(matches!(error, TlsError::FileSystemError { .. }));
        assert!(error.to_string().contains("binary-baseline.json"));
    }

    #[test]
    fn rejects_oversized_scan_before_reading() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("oversized.json");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(MAX_SCAN_RESULT_BYTES + 1).unwrap();

        let error = ScanDiffCommand::read_scan(&path).unwrap_err();
        assert!(error.to_string().contains("too large"));
    }

    #[tokio::test]
    async fn returns_drift_exit_for_changed_scan() {
        let directory = tempdir().unwrap();
        let previous_path = directory.path().join("previous.json");
        let current_path = directory.path().join("current.json");
        // The baseline measured TLS 1.3 as unsupported; the current scan finds it.
        let previous = ScanResults {
            target: "example.com:443".to_string(),
            protocols: vec![ProtocolTestResult {
                protocol: Protocol::TLS13,
                supported: false,
                inconclusive: false,
                preferred: false,
                ciphers_count: 0,
                handshake_time_ms: None,
                heartbeat_enabled: None,
                session_resumption_caching: None,
                session_resumption_tickets: None,
                secure_renegotiation: None,
            }],
            ..Default::default()
        };
        let mut current = previous.clone();
        current.protocols[0].supported = true;
        std::fs::write(&previous_path, previous.to_json(false).unwrap()).unwrap();
        std::fs::write(&current_path, current.to_json(false).unwrap()).unwrap();

        let exit = ScanDiffCommand::new(previous_path, current_path, true)
            .execute()
            .await
            .unwrap();
        assert_eq!(exit.code(), CommandExit::DRIFT_FAILURE);
    }

    /// A `--mx` JSON result as `--mx --json` writes it, one MX host whose
    /// TLS 1.3 support is `tls13`.
    fn write_mx_result(path: &Path, tls13: bool) {
        let scan = ScanResults {
            target: "mx1.example.com:25".to_string(),
            protocols: vec![ProtocolTestResult {
                protocol: Protocol::TLS13,
                supported: tls13,
                inconclusive: false,
                preferred: false,
                ciphers_count: 0,
                handshake_time_ms: None,
                heartbeat_enabled: None,
                session_resumption_caching: None,
                session_resumption_tickets: None,
                secure_renegotiation: None,
            }],
            ..Default::default()
        };
        let value = serde_json::json!({
            "scan_type": "mx_records",
            "domain": "example.com",
            "total_mx_servers": 2,
            "pqc_summary": [],
            "mail_security": null,
            "results": [
                {
                    "priority": 10,
                    "hostname": "mx1.example.com",
                    "success": true,
                    "scan_results": crate::output::json::scan_result_value(&scan).unwrap(),
                    "error": null,
                },
                {
                    "priority": 20,
                    "hostname": "mx2.example.com",
                    "success": false,
                    "scan_results": null,
                    "error": "connection refused",
                },
            ],
        });
        std::fs::write(path, value.to_string()).unwrap();
    }

    #[tokio::test]
    async fn compares_two_mx_results() {
        let directory = tempdir().unwrap();
        let previous = directory.path().join("previous-mx.json");
        let current = directory.path().join("current-mx.json");
        write_mx_result(&previous, true);
        write_mx_result(&current, false);
        for json in [false, true] {
            let exit = ScanDiffCommand::new(previous.clone(), current.clone(), json)
                .execute()
                .await
                .unwrap();
            assert_eq!(exit.code(), CommandExit::DRIFT_FAILURE);
        }
        for json in [false, true] {
            let exit = ScanDiffCommand::new(previous.clone(), previous.clone(), json)
                .execute()
                .await
                .unwrap();
            assert!(exit.is_success());
        }

        // A single-target scan compares only with a single-target scan.
        let single = directory.path().join("single.json");
        std::fs::write(
            &single,
            ScanResults {
                target: "mx1.example.com:25".to_string(),
                ..Default::default()
            }
            .to_json(false)
            .unwrap(),
        )
        .unwrap();
        let error = ScanDiffCommand::new(previous.clone(), single.clone(), false)
            .execute()
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Cannot compare a --mx result with a single-target scan")
        );
        let exit = ScanDiffCommand::new(single.clone(), single, false)
            .execute()
            .await
            .unwrap();
        assert!(exit.is_success());
        let error = ScanDiffCommand::read_scan(&previous).unwrap_err();
        assert!(error.to_string().contains("is a --mx result"), "{error}");
    }

    #[test]
    fn rejects_mx_results_that_do_not_match_the_schema() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("broken-mx.json");
        std::fs::write(
            &path,
            serde_json::json!({
                "scan_type": "mx_records",
                "domain": 1,
                "mail_security": "none",
                "results": [
                    { "priority": 70000, "success": "yes", "scan_results": {} },
                    { "hostname": "mx.example.com", "priority": 10, "success": true },
                ],
            })
            .to_string(),
        )
        .unwrap();
        let error = ScanDiffCommand::read_scan(&path).unwrap_err().to_string();
        for expected in [
            "Invalid CipherRun --mx result",
            "domain must be a string",
            "mail_security must be an object or null",
            "results[0].hostname must be a string",
            "results[0].priority must be an integer 0-65535",
            "results[0].success must be a boolean",
            "results[0].scan_results: Missing required field: target",
            "results[1].scan_results is missing",
        ] {
            assert!(error.contains(expected), "{expected}: {error}");
        }

        for (document, expected) in [
            (serde_json::json!([]), "Root must be an object"),
            (
                serde_json::json!({ "scan_type": "mx_records", "domain": "example.com" }),
                "results must be an array",
            ),
        ] {
            let errors = CipherRunSchema::validate_mx_collection(&document).unwrap_err();
            assert_eq!(errors, [expected]);
        }
        let errors = CipherRunSchema::validate_mx_collection(
            &serde_json::json!({ "scan_type": "other", "domain": "example.com", "results": [] }),
        )
        .unwrap_err();
        assert_eq!(errors, ["scan_type must be \"mx_records\""]);
    }
}
