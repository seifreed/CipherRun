use std::process::{Command, Stdio};
use tempfile::tempdir;

#[cfg(unix)]
fn fake_openssl(cipher_exit_code: u8) -> (tempfile::TempDir, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempdir().expect("temporary directory should be created");
    let path = directory.path().join("fake-openssl");
    std::fs::write(
        &path,
        format!(
            "#!/bin/sh\ncase \"$1\" in\nversion) echo 'OpenSSL 3.4.0' ;;\nciphers) echo 'TLS_AES_128_GCM_SHA256'; exit {cipher_exit_code} ;;\nesac\n"
        ),
    )
    .expect("fake OpenSSL executable should be written");
    let mut permissions = std::fs::metadata(&path)
        .expect("fake OpenSSL metadata should exist")
        .permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&path, permissions).expect("fake OpenSSL should be executable");
    (directory, path)
}

/// A `--connect-timeout` long enough to see a loopback connect refused:
/// Winsock retries a refused SYN for about two seconds before it reports
/// the refusal, which other kernels report at once.
fn refusal_timeout(elsewhere: &'static str) -> &'static str {
    if cfg!(windows) { "5" } else { elsewhere }
}

#[test]
fn test_main_version_output() {
    let exe = env!("CARGO_BIN_EXE_cipherrun");
    let output = Command::new(exe)
        .arg("--version")
        .output()
        .expect("binary should run");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("CipherRun v"));
    assert!(stdout.contains("Fast, Modular TLS/SSL Security Scanner"));
}

#[test]
fn test_main_help_output_is_successful_functional_output() {
    let exe = env!("CARGO_BIN_EXE_cipherrun");
    let output = Command::new(exe)
        .arg("--help")
        .env("CIPHERRUN_LOG_FORMAT", "json")
        .env("RUST_LOG", "info")
        .output()
        .expect("binary should run");

    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("Usage: cipherrun"));
    assert!(output.stderr.is_empty());
}

#[test]
fn test_main_without_arguments_prints_help() {
    let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
        .output()
        .expect("binary should run");

    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("Usage: cipherrun"));
}

#[test]
fn test_main_parse_failure_is_explained_without_echoing_the_argument() {
    let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
        .arg("--unknown-sensitive-option")
        .output()
        .expect("binary should run");

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Error: unexpected argument"), "{stderr}");
    assert!(!stderr.contains("unknown-sensitive-option"));
}

#[test]
fn test_main_no_color_flag_keeps_version_output_successful() {
    let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
        .args(["--no-color", "--version"])
        .output()
        .expect("binary should run");

    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("CipherRun v"));
}

#[test]
fn logger_lifecycle_events_stay_on_stderr() {
    let exe = env!("CARGO_BIN_EXE_cipherrun");
    let output = Command::new(exe)
        .arg("--version")
        .env("CIPHERRUN_LOG_FORMAT", "json")
        .env("RUST_LOG", "info")
        .output()
        .expect("binary should run");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("CLI output should be UTF-8");
    let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
    assert!(stdout.contains("CipherRun v"));
    assert!(!stdout.contains("logging.subscriber."));

    let events: Vec<serde_json::Value> = stderr
        .lines()
        .map(|line| serde_json::from_str(line).expect("stderr events should be JSON"))
        .collect();
    let initialized = events
        .iter()
        .find(|event| event["fields"]["event_name"] == "logging.subscriber.initialized")
        .expect("subscriber initialization should be observable");
    assert_eq!(initialized["level"], "INFO");
    assert_eq!(initialized["fields"]["outcome"], "started");
    assert_eq!(initialized["fields"]["format"], "json");

    let shutdown = events
        .iter()
        .find(|event| event["fields"]["event_name"] == "logging.subscriber.shutdown")
        .expect("subscriber shutdown should be observable");
    assert_eq!(shutdown["level"], "INFO");
    assert_eq!(shutdown["fields"]["outcome"], "flush_requested");
}

#[test]
fn starttls_only_failures_have_operation_specific_events() {
    let exe = env!("CARGO_BIN_EXE_cipherrun");
    let output = Command::new(exe)
        .args(["--starttls-only", "--starttls-smtp"])
        .env("CIPHERRUN_LOG_FORMAT", "json")
        .env("RUST_LOG", "info")
        .output()
        .expect("binary should run");

    assert!(!output.status.success());
    assert!(
        output.stdout.is_empty(),
        "failed operation should not emit results"
    );
    let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
    let events: Vec<serde_json::Value> = stderr
        .lines()
        .map(|line| serde_json::from_str(line).expect("stderr events should be JSON"))
        .collect();
    let failed = events
        .iter()
        .find(|event| event["fields"]["event_name"] == "cli.starttls_only.failed")
        .expect("STARTTLS-only failure should have an operation event");
    // A missing target is the caller's input error: WARN, not ERROR.
    assert_eq!(failed["level"], "WARN");
    assert_eq!(failed["fields"]["error_code"], "invalid_input");
    assert_eq!(failed["fields"]["operation"], "starttls_only");
    assert_eq!(failed["fields"]["error_type"], "TlsError");
    assert_eq!(failed["fields"]["outcome"], "error");
    assert!(failed["fields"]["duration_ms"].is_number());
    assert!(
        !stderr.contains("cli.failed"),
        "failure must not be logged twice"
    );
}

#[test]
fn starttls_only_success_reports_a_completed_operation() {
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        thread,
    };

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local SMTP port");
    let port = listener.local_addr().expect("read SMTP port").port();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept SMTP probe");
        let mut connection = BufReader::new(stream);
        connection
            .get_mut()
            .write_all(b"220 localhost ESMTP ready\r\n")
            .expect("send SMTP greeting");

        let mut command = String::new();
        connection.read_line(&mut command).expect("read SMTP EHLO");
        assert!(command.starts_with("EHLO "));
        connection
            .get_mut()
            .write_all(b"250-localhost\r\n250-STARTTLS\r\n250 OK\r\n")
            .expect("advertise STARTTLS");

        command.clear();
        connection
            .read_line(&mut command)
            .expect("read SMTP STARTTLS");
        assert_eq!(command, "STARTTLS\r\n");
        connection
            .get_mut()
            .write_all(b"220 Ready to start TLS\r\n")
            .expect("accept STARTTLS");
    });

    let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
        .args(["--starttls-only", "--starttls-smtp", "--allow-private"])
        .arg(format!("127.0.0.1:{port}"))
        .env("CIPHERRUN_LOG_FORMAT", "json")
        .env("RUST_LOG", "info")
        .output()
        .expect("CLI should execute the successful SMTP STARTTLS probe");
    server.join().expect("local SMTP fixture should complete");

    assert!(output.status.success());
    let result: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("STARTTLS result should be JSON");
    assert_eq!(result["starttls_supported"], true);

    let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
    let events: Vec<serde_json::Value> = stderr
        .lines()
        .map(|line| serde_json::from_str(line).expect("stderr events should be JSON"))
        .collect();
    let completed = events
        .iter()
        .find(|event| event["fields"]["event_name"] == "cli.starttls_only.completed")
        .expect("successful STARTTLS-only operation should be logged");
    assert_eq!(completed["level"], "INFO");
    assert_eq!(completed["fields"]["outcome"], "complete");
    assert_eq!(completed["fields"]["supported"], true);
    assert_eq!(completed["fields"]["exit_code"], 0);
    assert!(!stderr.contains("cli.failed"));
}

#[cfg(unix)]
#[test]
fn local_openssl_success_has_a_cli_completion_event() {
    let exe = env!("CARGO_BIN_EXE_cipherrun");
    let (_directory, openssl) = fake_openssl(0);
    let output = Command::new(exe)
        .args(["--local", "--openssl"])
        .arg(&openssl)
        .env("CIPHERRUN_LOG_FORMAT", "json")
        .env("RUST_LOG", "info")
        .output()
        .expect("CLI should run local OpenSSL");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("CLI output should be UTF-8");
    let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
    assert!(stdout.contains("OpenSSL: OpenSSL 3.4.0"));
    assert!(stdout.contains("TLS_AES_128_GCM_SHA256"));
    let events: Vec<serde_json::Value> = stderr
        .lines()
        .map(|line| serde_json::from_str(line).expect("stderr events should be JSON"))
        .collect();
    let completed = events
        .iter()
        .find(|event| {
            event["fields"]["event_name"] == "cli.operation.completed"
                && event["fields"]["operation"] == "list_local_openssl_ciphers"
        })
        .expect("local OpenSSL should have a completion event");
    assert_eq!(completed["level"], "INFO");
    assert_eq!(completed["fields"]["outcome"], "success");
    assert!(completed["fields"]["duration_ms"].is_number());
    assert!(!stderr.contains(&openssl.display().to_string()));
}

#[cfg(unix)]
#[test]
fn local_openssl_uses_the_default_executable_from_path() {
    use std::os::unix::fs::symlink;

    let (directory, fake) = fake_openssl(0);
    symlink(&fake, directory.path().join("openssl"))
        .expect("default OpenSSL executable should be available on PATH");
    let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
        .arg("--local")
        .env("PATH", directory.path())
        .env("CIPHERRUN_LOG_FORMAT", "json")
        .env("RUST_LOG", "info")
        .output()
        .expect("CLI should run the default OpenSSL executable");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("CLI output should be UTF-8");
    assert!(stdout.contains("OpenSSL: OpenSSL 3.4.0"));
    assert!(stdout.contains("TLS_AES_128_GCM_SHA256"));
    let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
    let events: Vec<serde_json::Value> = stderr
        .lines()
        .map(|line| serde_json::from_str(line).expect("stderr events should be JSON"))
        .collect();
    assert!(events.iter().any(|event| {
        event["fields"]["event_name"] == "cli.operation.completed"
            && event["fields"]["operation"] == "list_local_openssl_ciphers"
    }));
}

#[cfg(unix)]
#[test]
fn local_openssl_failure_has_one_safe_operation_event() {
    let exe = env!("CARGO_BIN_EXE_cipherrun");
    let (_directory, openssl) = fake_openssl(7);
    let output = Command::new(exe)
        .args(["--local", "--openssl"])
        .arg(&openssl)
        .env("CIPHERRUN_LOG_FORMAT", "json")
        .env("RUST_LOG", "info")
        .output()
        .expect("CLI should run local OpenSSL");

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
    let events: Vec<serde_json::Value> = stderr
        .lines()
        .map(|line| serde_json::from_str(line).expect("stderr events should be JSON"))
        .collect();
    let failed = events
        .iter()
        .find(|event| {
            event["fields"]["event_name"] == "cli.operation.failed"
                && event["fields"]["operation"] == "list_local_openssl_ciphers"
        })
        .expect("local OpenSSL failure should have an operation event");
    assert_eq!(failed["level"], "ERROR");
    assert_eq!(failed["fields"]["outcome"], "error");
    assert!(failed["fields"]["error_code"].is_string());
    assert!(failed["fields"]["duration_ms"].is_number());
    assert_eq!(
        events
            .iter()
            .filter(|event| event["fields"]["event_name"] == "cli.operation.failed")
            .count(),
        1
    );
    assert!(!stderr.contains("cli.failed"));
    assert!(!stderr.contains(&openssl.display().to_string()));
}

#[test]
#[cfg(unix)]
fn rolling_file_startup_fallback_redacts_paths_and_os_errors() {
    use std::os::unix::fs::PermissionsExt;

    let exe = env!("CARGO_BIN_EXE_cipherrun");
    let directory = tempdir().expect("temporary directory should be created");
    let log_path = directory.path().join("diagnostics.jsonl");
    let log_dir = directory.path().join(".diagnostics.jsonl.d");
    std::fs::create_dir(&log_dir).expect("log directory should be created");
    for days_ago in 10..18 {
        let date = (chrono::Utc::now() - chrono::Duration::days(days_ago))
            .format("%Y-%m-%d")
            .to_string();
        std::fs::write(
            log_dir.join(format!("diagnostics.jsonl.{date}")),
            b"old log\n",
        )
        .expect("old log entry should be created");
    }
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    std::fs::write(
        log_dir.join(format!("diagnostics.jsonl.{today}")),
        b"existing\n",
    )
    .expect("current log should be created");
    std::fs::set_permissions(&log_dir, std::fs::Permissions::from_mode(0o555))
        .expect("log directory should become read-only");

    let output = Command::new(exe)
        .args(["--version", "--logfile"])
        .arg(&log_path)
        .env("CIPHERRUN_LOG_FORMAT", "json")
        .env("RUST_LOG", "info")
        .output()
        .expect("binary should run");

    assert!(output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
    std::fs::set_permissions(&log_dir, std::fs::Permissions::from_mode(0o755))
        .expect("log directory should become writable for cleanup");
    let sanitized_stderr = stderr.replace(
        &directory.path().display().to_string(),
        "<temporary-log-directory>",
    );
    assert!(
        sanitized_stderr.contains("logging.file_retention.delete_failed"),
        "{sanitized_stderr}"
    );
    assert!(!stderr.contains(&directory.path().display().to_string()));
    assert!(!stderr.contains("Failed to remove old log file"));
}

#[test]
fn test_main_list_compliance_output() {
    let exe = env!("CARGO_BIN_EXE_cipherrun");
    let output = Command::new(exe)
        .arg("--list-compliance")
        .output()
        .expect("binary should run");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Available Compliance Frameworks"));
    assert!(stdout.contains("Usage: cipherrun --compliance"));
}

#[test]
fn schema_subcommand_runs_through_cli_router_and_logs_completion() {
    let directory = tempdir().expect("temporary directory should be created");
    let schema_path = directory.path().join("scan-results.schema.json");
    let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
        .args(["schema", "--output"])
        .arg(&schema_path)
        .env("CIPHERRUN_LOG_FORMAT", "json")
        .env("RUST_LOG", "info")
        .output()
        .expect("CLI should execute the schema subcommand");

    assert!(output.status.success());
    let schema: serde_json::Value =
        serde_json::from_slice(&std::fs::read(schema_path).expect("schema should be written"))
            .expect("schema should be valid JSON");
    assert_eq!(schema["title"], "CipherRun Scan Results");

    let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
    let events = stderr
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("event should be JSON"))
        .collect::<Vec<_>>();
    let completed = events
        .iter()
        .find(|event| event["fields"]["event_name"] == "cli.command.finished")
        .expect("routed CLI command should log completion");
    assert_eq!(completed["fields"]["operation"], "SchemaCommand");
    assert_eq!(completed["fields"]["outcome"], "complete");
    assert_eq!(completed["fields"]["exit_code"], 0);
    assert!(completed["fields"]["duration_ms"].is_number());
}

#[test]
fn routed_cli_failure_emits_only_one_command_error_event() {
    let directory = tempdir().expect("temporary directory should be created");
    let schema_path = directory.path().join("missing").join("schema.json");
    let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
        .args(["schema", "--output"])
        .arg(schema_path)
        .env("CIPHERRUN_LOG_FORMAT", "json")
        .env("RUST_LOG", "info")
        .output()
        .expect("CLI should execute the schema subcommand");

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
    let events = stderr
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("event should be JSON"))
        .collect::<Vec<_>>();
    let failures = events
        .iter()
        .filter(|event| event["fields"]["event_name"] == "cli.command.failed")
        .collect::<Vec<_>>();
    assert_eq!(failures.len(), 1, "{stderr}");
    assert_eq!(failures[0]["fields"]["operation"], "SchemaCommand");
    assert_eq!(failures[0]["fields"]["outcome"], "error");
    assert!(!stderr.contains("\"event_name\":\"cli.failed\""));
}

#[test]
fn post_logging_validation_failure_is_one_structured_redacted_event() {
    let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
        .args(["--append", "--overwrite", "secret.internal:443"])
        .env("CIPHERRUN_LOG_FORMAT", "json")
        .env("RUST_LOG", "info")
        .output()
        .expect("CLI should execute");

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
    let events = stderr
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .collect::<Vec<_>>();
    let failures = events
        .iter()
        .filter(|event| event["fields"]["event_name"] == "cli.failed")
        .collect::<Vec<_>>();
    assert_eq!(failures.len(), 1, "{stderr}");
    // Conflicting flags are the caller's input error: WARN, and no ERROR.
    assert_eq!(failures[0]["level"], "WARN");
    assert!(
        events.iter().all(|event| event["level"] != "ERROR"),
        "{stderr}"
    );
    assert_eq!(failures[0]["fields"]["error_type"], "TlsError");
    assert!(failures[0]["fields"]["error_code"].is_string());
    assert!(!stderr.contains("secret.internal"));
    assert!(!stderr.contains("failed before logging was initialized"));
}

#[test]
fn json_logs_explain_a_rejected_flag_in_a_json_event() {
    let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
        .args(["127.0.0.1:1", "--all"])
        .env("CIPHERRUN_LOG_FORMAT", "json")
        .output()
        .expect("CLI should execute");

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
    let events = stderr
        .lines()
        .map(serde_json::from_str::<serde_json::Value>)
        .collect::<Result<Vec<_>, _>>()
        .unwrap_or_else(|error| panic!("every stderr line should be JSON ({error}): {stderr}"));
    assert_eq!(events.len(), 1, "{stderr}");
    assert_eq!(events[0]["fields"]["event_name"], "cli.failed");
    assert_eq!(events[0]["level"], "WARN");
    let reason = events[0]["fields"]["error"].as_str().unwrap_or_default();
    assert!(reason.contains("--all"), "{stderr}");
}

#[test]
fn text_logs_explain_the_users_own_flag_errors() {
    let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
        .args([
            "--csv",
            "report.csv",
            "--append",
            "--overwrite",
            "example.com:443",
        ])
        .output()
        .expect("CLI should execute");

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
    assert!(
        stderr
            .lines()
            .any(|line| line == "Error: Cannot combine --append with --overwrite"),
        "{stderr}"
    );
}

#[test]
fn config_file_failures_are_explained_without_leaking_secrets() {
    let dir = tempdir().expect("temp dir");
    let policy = dir.path().join("policy.yaml");
    std::fs::write(&policy, "rules: [\n").expect("write policy");
    let database = dir.path().join("db.toml");
    std::fs::write(&database, "[database]\npassword = \"Sup3rSecret\n").expect("write db config");

    let explain = |args: &[&std::ffi::OsStr]| {
        let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
            .args(args)
            .output()
            .expect("CLI should execute");
        assert!(!output.status.success());
        String::from_utf8(output.stderr).expect("diagnostics should be UTF-8")
    };

    let stderr = explain(&[
        "--policy".as_ref(),
        policy.as_os_str(),
        "example.com".as_ref(),
    ]);
    assert!(
        stderr.lines().any(|line| line.starts_with(&format!(
            "Error: Parse error: Failed to parse policy file '{}': error: line 1 column 8",
            policy.display()
        ))),
        "{stderr}"
    );

    let stderr = explain(&[
        "--db-config".as_ref(),
        database.as_os_str(),
        "--history".as_ref(),
        "example.com".as_ref(),
    ]);
    assert!(
        stderr
            .lines()
            .any(|line| line.starts_with("Error: Database error: Failed to parse config")),
        "{stderr}"
    );
    assert!(stderr.contains("password = ***"), "{stderr}");
    assert!(!stderr.contains("Sup3rSecret"), "{stderr}");
}

#[test]
fn private_target_refusal_tells_the_user_how_to_opt_in() {
    let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
        .args(["127.0.0.1:443", "-p"])
        .output()
        .expect("CLI should execute");

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
    let explanation = stderr
        .lines()
        .find(|line| line.starts_with("Error: "))
        .unwrap_or_else(|| panic!("missing user-facing error in {stderr}"));
    assert!(explanation.contains("--allow-private"), "{explanation}");
}

#[test]
fn target_accepting_no_tcp_connection_fails_fast_with_an_explanation() {
    let closed_port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind local port")
        .local_addr()
        .expect("local address")
        .port();
    let cases = [
        (
            format!("127.0.0.1:{closed_port}"),
            format!("Error: cannot connect to 127.0.0.1:{closed_port} (connection refused)"),
        ),
        // TEST-NET-1 is never routed: the single connect times out.
        (
            "192.0.2.1:443".to_string(),
            "Error: cannot connect to 192.0.2.1:443 (connection timed out)".to_string(),
        ),
    ];
    for (target, expected) in cases {
        let started = std::time::Instant::now();
        let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
            .args([target.as_str(), "--allow-private", "--connect-timeout"])
            .arg(refusal_timeout("1"))
            .output()
            .expect("CLI should execute");

        assert!(!output.status.success(), "{target}: {:?}", output.status);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "{target}"
        );
        let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
        assert!(stderr.lines().any(|line| line == expected), "{stderr}");
        let stdout = String::from_utf8(output.stdout).expect("output should be UTF-8");
        assert!(
            !stdout.contains("Grade"),
            "no report for an unreachable target: {stdout}"
        );
    }
}

#[test]
fn unicode_idn_target_is_scanned_by_its_ascii_form() {
    let closed_port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind local port")
        .local_addr()
        .expect("local address")
        .port();
    let target = format!("bücher.de:{closed_port}");
    let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
        .args([target.as_str(), "--ip", "127.0.0.1", "--allow-private"])
        .args(["--sni-name", "münchen.de", "--connect-timeout"])
        .arg(refusal_timeout("1"))
        .output()
        .expect("CLI should execute");

    // The IDN passed validation and the scan reached the connect step.
    let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
    let expected = format!(
        "Error: cannot connect to xn--bcher-kva.de:{closed_port} (127.0.0.1: connection refused)"
    );
    assert!(stderr.lines().any(|line| line == expected), "{stderr}");
}

#[test]
fn invalid_unicode_idns_are_rejected_with_an_idna_error() {
    for args in [
        vec!["bü|cher.de", "-p"],
        vec!["example.com", "-p", "--sni-name", "bü cher.de"],
        vec!["--mx", "bü cher.de"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
            .args(&args)
            .output()
            .expect("CLI should execute");

        assert!(!output.status.success(), "{args:?}");
        let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
        assert!(
            stderr.contains("is not a valid internationalized domain name"),
            "{args:?}: {stderr}"
        );
    }
}

#[test]
fn closed_stdout_reader_does_not_crash_the_cli() {
    use std::process::Stdio;

    let mut child = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
        .arg("--show-ciphers")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("CLI should start");
    // Close the read end before the CLI prints, as `| head -0` would.
    drop(child.stdout.take());
    let output = child.wait_with_output().expect("CLI should exit");

    assert!(output.status.success(), "{:?}", output.status);
    let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
    assert!(!stderr.contains("process.panic"), "{stderr}");
}

#[test]
fn test_main_show_ciphers_output() {
    let exe = env!("CARGO_BIN_EXE_cipherrun");
    let output = Command::new(exe)
        .arg("--show-ciphers")
        .output()
        .expect("binary should run");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Supported Cipher Suites"));
    assert!(stdout.contains("Total:"));
}

#[test]
fn test_main_api_config_example() {
    let exe = env!("CARGO_BIN_EXE_cipherrun");
    let dir = tempdir().expect("test assertion should succeed");
    let config_path = dir.path().join("api-config.toml");

    let output = Command::new(exe)
        .arg("--api-config-example")
        .arg(&config_path)
        .env("CIPHERRUN_LOG_FORMAT", "json")
        .env("RUST_LOG", "info")
        .output()
        .expect("binary should run");

    assert!(output.status.success());
    assert!(config_path.exists());
    let contents = std::fs::read_to_string(&config_path).expect("test assertion should succeed");
    assert!(contents.contains("host ="));
    let token_path = config_path.with_extension("token");
    let token = std::fs::read_to_string(token_path).expect("bootstrap token should be written");
    let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
    let events: Vec<serde_json::Value> = stderr
        .lines()
        .map(|line| serde_json::from_str(line).expect("stderr events should be JSON"))
        .collect();
    let completed = events
        .iter()
        .find(|event| {
            event["fields"]["event_name"] == "cli.operation.completed"
                && event["fields"]["operation"] == "create_api_config_example"
        })
        .expect("API config generation should have a completion event");
    assert_eq!(completed["level"], "INFO");
    assert!(completed["fields"]["duration_ms"].is_number());
    // The example holds a persistent credential, not a throwaway temporary key.
    assert!(
        events
            .iter()
            .all(|event| event["fields"]["event_name"] != "api.config.generated_key"),
        "{stderr}"
    );
    assert!(events.iter().any(|event| event["fields"]["event_name"]
        == "api.config.bootstrap_credential_created"
        && event["level"] == "INFO"));
    assert!(!stderr.contains(&dir.path().display().to_string()));
    assert!(!stderr.contains(&token));
}

#[test]
fn test_main_db_config_example() {
    let exe = env!("CARGO_BIN_EXE_cipherrun");
    let dir = tempdir().expect("test assertion should succeed");
    let config_path = dir.path().join("db-config.toml");

    let output = Command::new(exe)
        .arg("--db-config-example")
        .arg(&config_path)
        .env("CIPHERRUN_LOG_FORMAT", "json")
        .env("RUST_LOG", "info")
        .output()
        .expect("binary should run");

    assert!(output.status.success());
    assert!(config_path.exists());
    let contents = std::fs::read_to_string(&config_path).expect("test assertion should succeed");
    assert!(contents.contains("[database]"));
    assert!(contents.contains("type ="));
    let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
    let events: Vec<serde_json::Value> = stderr
        .lines()
        .map(|line| serde_json::from_str(line).expect("stderr events should be JSON"))
        .collect();
    let completed = events
        .iter()
        .find(|event| {
            event["fields"]["event_name"] == "cli.operation.completed"
                && event["fields"]["operation"] == "create_database_config_example"
        })
        .expect("database config generation should have a completion event");
    assert_eq!(completed["level"], "INFO");
    assert!(completed["fields"]["duration_ms"].is_number());
    assert!(!stderr.contains(&dir.path().display().to_string()));
    assert!(!stderr.contains("secure_password"));
}

#[test]
fn api_config_example_write_failure_is_logged_once_without_paths_or_secrets() {
    let exe = env!("CARGO_BIN_EXE_cipherrun");
    let directory = tempdir().expect("temporary directory should be created");
    let config_path = directory.path().join("api-config.toml");
    std::fs::write(&config_path, "existing credentials")
        .expect("existing config should be written");

    let output = Command::new(exe)
        .arg("--api-config-example")
        .arg(&config_path)
        .env("CIPHERRUN_LOG_FORMAT", "json")
        .env("RUST_LOG", "info")
        .output()
        .expect("binary should run");

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
    let events: Vec<serde_json::Value> = stderr
        .lines()
        .map(|line| serde_json::from_str(line).expect("stderr events should be JSON"))
        .collect();
    let failed = events
        .iter()
        .find(|event| {
            event["fields"]["event_name"] == "cli.operation.failed"
                && event["fields"]["operation"] == "create_api_config_example"
        })
        .expect("API config write failure should have an operation event");
    assert_eq!(failed["level"], "ERROR");
    assert_eq!(failed["fields"]["outcome"], "error");
    assert!(failed["fields"]["error_code"].is_string());
    assert!(failed["fields"]["duration_ms"].is_number());
    assert_eq!(
        events
            .iter()
            .filter(|event| event["fields"]["event_name"] == "cli.operation.failed")
            .count(),
        1
    );
    assert!(!stderr.contains("cli.failed"));
    // The path is named only in the failure's own explanation.
    let explanation = failed["fields"]["error"].as_str().expect("failure reason");
    let path = directory.path().display().to_string();
    // JSON escapes a Windows path's backslashes in the raw stderr text.
    let escaped = serde_json::to_string(&path).expect("path as JSON");
    let escaped = &escaped[1..escaped.len() - 1];
    assert_eq!(
        stderr.matches(escaped).count(),
        explanation.matches(&path).count()
    );
    assert!(!stderr.contains("bootstrap-admin"));
}

#[test]
fn json_log_failures_carry_the_redacted_reason() {
    let dir = tempdir().expect("temp dir");
    let database = dir.path().join("db.toml");
    std::fs::write(&database, "[database]\npassword = \"Sup3rSecret\n").expect("write db config");

    let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
        .arg("--db-config")
        .arg(&database)
        .args(["--history", "example.com"])
        .env("CIPHERRUN_LOG_FORMAT", "json")
        .env("RUST_LOG", "info")
        .output()
        .expect("CLI should execute");

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
    let failures = stderr
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("stderr stays JSON"))
        .filter(|event| event["level"] == "ERROR")
        .collect::<Vec<_>>();
    assert_eq!(failures.len(), 1, "{stderr}");
    let reason = failures[0]["fields"]["error"]
        .as_str()
        .expect("failure reason");
    assert!(
        reason.starts_with("Database error: Failed to parse config"),
        "{reason}"
    );
    assert!(reason.contains("password = ***"), "{reason}");
    assert!(!stderr.contains("Sup3rSecret"), "{stderr}");
}

#[test]
fn text_log_failures_state_the_reason_once_on_stderr_and_keep_it_in_the_log_file() {
    let dir = tempdir().expect("temp dir");
    let database = dir.path().join("db.toml");
    std::fs::write(&database, "[database]\npassword = \"Sup3rSecret\n").expect("write db config");
    let log_path = dir.path().join("failure.log");

    let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
        .arg("--db-config")
        .arg(&database)
        .arg("--logfile")
        .arg(&log_path)
        .args(["--history", "example.com"])
        .env("CIPHERRUN_LOG_FORMAT", "text")
        .env("RUST_LOG", "info")
        .output()
        .expect("CLI should execute");

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
    assert!(
        stderr.contains("Error: Database error: Failed to parse config"),
        "{stderr}"
    );
    assert_eq!(
        stderr.matches("Failed to parse config").count(),
        1,
        "{stderr}"
    );
    assert!(
        stderr.contains("cli."),
        "the failure event is still logged: {stderr}"
    );
    assert!(!stderr.contains("Sup3rSecret"), "{stderr}");

    let log = std::fs::read_dir(dir.path().join(".failure.log.d"))
        .expect("log directory")
        .map(|entry| std::fs::read_to_string(entry.expect("log entry").path()).expect("log file"))
        .collect::<String>();
    let failure = log
        .lines()
        .find(|line| line.contains("ERROR") && line.contains("cli."))
        .unwrap_or_else(|| panic!("the log file has the failure event: {log}"));
    assert!(
        failure.contains("error=Database error: Failed to parse config"),
        "{failure}"
    );
    assert!(failure.contains("password = ***"), "{failure}");
    assert!(!log.contains("Sup3rSecret"), "{log}");
}

#[test]
fn concurrent_cli_processes_preserve_events_in_shared_rolling_log() {
    let exe = env!("CARGO_BIN_EXE_cipherrun");
    let dir = tempdir().expect("test assertion should succeed");
    let log_path = dir.path().join("shared.jsonl");
    let log_dir = dir.path().join(".shared.jsonl.d");
    let processes = (0..8)
        .map(|_| {
            Command::new(exe)
                .args(["--profile", "safe", "--full", "--logfile"])
                .arg(&log_path)
                .env("CIPHERRUN_LOG_FORMAT", "json")
                .env("RUST_LOG", "info")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("CLI process should start")
        })
        .collect::<Vec<_>>();

    for process in processes {
        assert!(!process.wait_with_output().unwrap().status.success());
    }

    let events = std::fs::read_dir(log_dir)
        .unwrap()
        .map(|entry| std::fs::read_to_string(entry.unwrap().path()).unwrap())
        .collect::<String>();
    assert_eq!(events.matches("\"event_name\":\"cli.failed\"").count(), 8);
}

#[test]
fn sqlite_db_init_does_not_depend_on_the_working_directory() {
    let workdir = tempdir().expect("working directory should be created");
    let database = workdir.path().join("cipherrun.db");
    let config = workdir.path().join("db.toml");
    std::fs::write(
        &config,
        format!(
            "[database]\ntype = \"sqlite\"\npath = '{}'\n",
            database.display()
        ),
    )
    .expect("database config should be written");

    let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
        .current_dir(workdir.path())
        .arg("--db-config")
        .arg(&config)
        .arg("--db-init")
        .output()
        .expect("binary should run");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("event_name=\"database.migrations.completed\""));
}

#[test]
fn pqc_ssh_probe_failures_print_a_safe_explanation() {
    // Port 1 on loopback refuses deterministically; a freed ephemeral port
    // can be reused by a parallel test before the probe connects.
    let closed_port = 1;
    // A SOCKS5 proxy that asks for credentials and rejects them.
    let proxy = std::net::TcpListener::bind("127.0.0.1:0").expect("bind proxy");
    let proxy_port = proxy.local_addr().expect("proxy address").port();
    let proxy_thread = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut client, _) = proxy.accept().expect("proxy accept");
        let mut greeting = [0u8; 4];
        client.read_exact(&mut greeting).expect("greeting");
        client.write_all(&[5, 2]).expect("method");
        let mut auth = [0u8; 64];
        let _ = client.read(&mut auth);
        client.write_all(&[1, 1]).expect("auth status");
    });
    let socks = format!("socks5://scanuser:hunter2secret@127.0.0.1:{proxy_port}");
    let cases = [
        (
            vec![
                "pqc".to_string(),
                "--ssh-host".to_string(),
                format!("127.0.0.1:{closed_port}"),
            ],
            format!("Error: SSH probe of 127.0.0.1:{closed_port} failed: connection refused"),
        ),
        (
            vec![
                "--proxy".to_string(),
                socks,
                "pqc".to_string(),
                "--ssh-host".to_string(),
                "192.0.2.1".to_string(),
            ],
            "Error: SSH probe of 192.0.2.1 failed: SOCKS5 proxy: proxy rejected the username/password"
                .to_string(),
        ),
    ];
    for (args, expected) in cases {
        let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
            .args(["--allow-private", "--connect-timeout"])
            .arg(refusal_timeout("2"))
            .args(&args)
            .output()
            .expect("CLI should execute");
        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
        assert!(stderr.lines().any(|line| line == expected), "{stderr}");
        assert!(!stderr.contains("hunter2secret"), "{stderr}");
    }
    proxy_thread.join().expect("proxy thread");
}

#[test]
fn json_multi_ip_runs_without_test_all_ips_but_not_with_first_ip_only() {
    let directory = tempdir().expect("temporary directory");
    let export = directory.path().join("multi-ip.json");
    let closed_port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind local port")
        .local_addr()
        .expect("local address")
        .port();
    let target = format!("127.0.0.1:{closed_port}");
    let run = |extra: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
            .args([target.as_str(), "--allow-private", "--connect-timeout"])
            .arg(refusal_timeout("1"))
            .arg("--json-multi-ip")
            .arg(&export)
            .args(extra)
            .env("RUST_LOG", "info")
            .output()
            .expect("CLI should execute");
        String::from_utf8(output.stderr).expect("diagnostics should be UTF-8")
    };

    // All addresses are scanned by default: the option is accepted and the
    // scan starts (the closed port then refuses it, unless a parallel test
    // reused the port).
    let stderr = run(&[]);
    assert!(!stderr.contains("--test-all-ips"), "{stderr}");
    assert!(!stderr.contains("--json-multi-ip needs"), "{stderr}");
    assert!(stderr.contains("scanner.target.initialized"), "{stderr}");

    // A single-address mode is refused before any scan.
    let stderr = run(&["--first-ip-only"]);
    assert!(
        stderr.contains("--json-multi-ip needs every resolved address scanned"),
        "{stderr}"
    );
    assert!(!stderr.contains("scanner.target.initialized"), "{stderr}");
}

#[test]
fn pqc_with_nothing_selected_is_a_usage_error() {
    let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
        .arg("pqc")
        .output()
        .expect("CLI should execute");
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).expect("diagnostics should be UTF-8");
    assert!(
        stderr.contains("nothing to scan; select --ssh, --vpn, --code or --ssh-host"),
        "{stderr}"
    );
}

#[test]
fn global_flags_are_accepted_after_the_subcommand() {
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
            .args(args)
            .output()
            .expect("CLI should execute");
        assert_eq!(output.status.code(), Some(1));
        String::from_utf8(output.stderr).expect("diagnostics should be UTF-8")
    };
    // The SSH probe's network flags work after `pqc`: --allow-private lets
    // the loopback probe reach the (refusing) port instead of the SSRF guard.
    let stderr = run(&[
        "pqc",
        "--ssh-host",
        "127.0.0.1:1",
        "--allow-private",
        "--connect-timeout",
        refusal_timeout("2"),
        "-v",
    ]);
    assert!(
        stderr.contains("Error: SSH probe of 127.0.0.1:1 failed: connection refused"),
        "{stderr}"
    );
    // A global flag a subcommand does not use is still refused by name.
    let stderr = run(&["diff", "a.json", "b.json", "--allow-private"]);
    assert!(
        stderr.contains("--allow-private is not supported with diff"),
        "{stderr}"
    );
}

#[test]
fn ct_fed_monitor_takes_the_monitor_trust_flags() {
    let dir = tempfile::tempdir().expect("temp dir");
    let config = dir.path().join("monitor.toml");
    std::fs::write(&config, "[monitor]\ndefault_interval_seconds = 600\n").expect("config");
    let missing_ca = dir.path().join("missing-root.pem");
    // --add-ca reaches the CT-fed monitor's checks: an unreadable CA stops it
    // at startup, before any CT log is contacted, as it stops --monitor.
    let output = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
        .arg("--ct-logs")
        .arg("--ct-monitor-config")
        .arg(&config)
        .arg("--add-ca")
        .arg(&missing_ca)
        .args(["--allow-private", "-4", "--phone-out"])
        .output()
        .expect("binary should run");

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Invalid additional CA path"), "{stderr}");
    assert!(!stderr.contains("is not supported with"), "{stderr}");
}
