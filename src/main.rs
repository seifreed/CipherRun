#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]
// CipherRun - A fast, modular, and scalable TLS/SSL security scanner
// Copyright (C) 2025 Marc Rivero (@seifreed)
// Licensed under GPL-3.0
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, version 3.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

use cipherrun::Args;
use cipherrun::commands::{CommandExit, CommandRouter};
use cipherrun::external::openssl_client::OpenSslClient;
use clap::CommandFactory;
use colored::control;
use std::process::ExitCode;
use tracing::Instrument;
use tracing::info;

/// Stack for each tokio worker thread. The default 2 MiB is too small for the
/// deepest scan futures in unoptimized builds (a parallel mass scan of a
/// multi-IP host overflowed it in `ProtocolTester::test_protocol_on_ip`).
// ponytail: fixed size; box the largest futures if this ever needs to grow.
const WORKER_STACK_BYTES: usize = 16 * 1024 * 1024;

fn main() -> ExitCode {
    // Same failure behaviour as `#[tokio::main]`, plus a larger worker stack.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(WORKER_STACK_BYTES)
        .build()
        .expect("Failed building the Runtime");
    // The CLI runs as a task, on a worker's stack: `block_on` polls its
    // future on the main thread, whose stack is the platform's (1 MiB on
    // Windows, where a default scan overflowed it).
    joined_exit_code(runtime.block_on(runtime.spawn(async_main())))
}

/// The CLI task's exit code; a panic in it continues on the main thread,
/// with its payload, as it would have on the main thread itself.
fn joined_exit_code(joined: Result<ExitCode, tokio::task::JoinError>) -> ExitCode {
    match joined {
        Ok(code) => code,
        Err(error) => std::panic::resume_unwind(error.into_panic()),
    }
}

async fn async_main() -> ExitCode {
    cipherrun::logging::install_safe_panic_hook();
    match run_cli().await {
        Ok(exit) => ExitCode::from(process_exit_code(exit)),
        Err(error) => {
            report_cli_failure(
                &error,
                tracing::dispatcher::has_been_set(),
                cipherrun::logging::json_logs_requested(),
            );
            ExitCode::from(1)
        }
    }
}

/// Map a command exit contract onto a process exit status byte.
fn process_exit_code(exit: CommandExit) -> u8 {
    let code = exit.code();
    if code < 0 {
        1
    } else {
        code.clamp(0, 255) as u8
    }
}

/// Report a top-level CLI failure to the user on stderr.
///
/// A CLI failure must always say why: an exit status alone does not tell the
/// user what to fix. Every error is explained through [`user_facing_message`],
/// which redacts secrets and neutralises server-controlled text. With JSON
/// logs every stderr line must stay a JSON event, so the explanation is the
/// `error` field of the failure event `run_cli` emits once logging is up.
/// Text logs omit that field on stderr only, where this `Error:` line states
/// it; the log file and the OTLP export keep it. A failure before logging is
/// up (a rejected flag) is written as that same `cli.failed` event.
fn report_cli_failure(error: &cipherrun::TlsError, logging_initialized: bool, json_logs: bool) {
    if !json_logs {
        eprintln!("Error: {}", user_facing_message(error));
    } else if !logging_initialized {
        eprintln!("{}", pre_logging_failure_event(error));
    }
}

/// The `cli.failed` JSON event, in the subscriber's line layout, for a
/// failure that happened before the subscriber was installed.
fn pre_logging_failure_event(error: &cipherrun::TlsError) -> String {
    let level = if error.is_caller_error() {
        "WARN"
    } else {
        "ERROR"
    };
    serde_json::json!({
        "timestamp": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
        "level": level,
        "fields": {
            "message": "CLI command failed",
            "event_name": "cli.failed",
            "error_type": "TlsError",
            "error_code": error.observability_code(),
            "error": user_facing_message(error),
        },
        "target": "cipherrun",
    })
    .to_string()
}

/// Longest explanation printed for one error; server-controlled details
/// (unexpected responses, STARTTLS replies) can otherwise flood the terminal.
const MAX_USER_FACING_MESSAGE_CHARS: usize = 1024;

/// The explanation of any CLI failure, safe to print on a terminal.
///
/// Every variant shows its `Display` text: config parse errors, database
/// connection failures and certificate loading errors are as actionable as
/// rejected flags. Secrets are redacted first (URL userinfo such as
/// `postgres://user:password@host`, `password=`/`token=`/`api_key=` style
/// values and `Bearer` credentials), then control characters are escaped so
/// server-controlled text cannot inject terminal escape sequences or fake
/// lines, and the result is capped in length.
fn user_facing_message(error: &cipherrun::TlsError) -> String {
    let text = match error {
        // Already phrased for the user; the variant prefix adds nothing.
        cipherrun::TlsError::InvalidInput { message } => message.clone(),
        other => other.to_string(),
    };
    let redacted = redact_secrets(&text);
    let mut message = String::new();
    for (index, character) in redacted.chars().enumerate() {
        if index == MAX_USER_FACING_MESSAGE_CHARS {
            message.push_str("...");
            break;
        }
        // Newlines keep multi-line config errors (a quoted line and its
        // caret) readable; other control characters could drive the terminal.
        if character.is_control() && character != '\n' {
            message.extend(character.escape_default());
        } else {
            message.push(character);
        }
    }
    message
}

/// Replace credentials that error texts can carry with `***`.
///
/// Config parse errors quote the offending line, so a value is redacted even
/// when its quote or array is unterminated.
///
/// URL userinfo is everything between `//` and the last `@` of the URL
/// (RFC 3986 §3.2.1; WHATWG URL parsers also split the authority at its last
/// `@`). The URL a message quotes may be malformed, with an unencoded `/`,
/// `?`, `#` or `@` inside the password, so the match runs to the last `@`
/// before whitespace: a path containing `@` is hidden too, which costs
/// detail but never leaks part of a password.
fn redact_secrets(text: &str) -> String {
    static URL_USERINFO: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"([A-Za-z][A-Za-z0-9+.-]*://)\S*@").expect("valid regex")
    });
    static BEARER: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]+").expect("valid regex")
    });
    static KEY_VALUE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r#"(?i)(\w*(?:password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|webhook|credential|auth)\w*\s*[=:]\s*)((?:(?:bearer|basic)\s+)?(?:"[^"\n]*"?|'[^'\n]*'?|\[[^\]\n]*\]?|[^\s;&,'"]+))"#,
        )
        .expect("valid regex")
    });
    let text = URL_USERINFO.replace_all(text, "${1}***@");
    let text = BEARER.replace_all(&text, "${1} ***");
    KEY_VALUE.replace_all(&text, "${1}***").into_owned()
}

/// A rejected command line (unknown flag, invalid or missing value) is the
/// user's own input, so explain it on stderr. The raw rejected token is never
/// echoed: a mistyped flag or a value given to the wrong flag can be a secret.
/// Only names of defined flags, their valid values and clap's suggestion of a
/// defined flag are shown.
fn clap_parse_error(error: &clap::Error) -> cipherrun::TlsError {
    use clap::error::{ContextKind, ContextValue, ErrorKind};

    let strings = |kind: ContextKind| -> Vec<String> {
        match error.get(kind) {
            Some(ContextValue::String(value)) => vec![value.clone()],
            Some(ContextValue::Strings(values)) => values.clone(),
            _ => Vec::new(),
        }
    };
    let mut message = match error.kind() {
        ErrorKind::InvalidValue => "invalid value".to_string(),
        ErrorKind::UnknownArgument => "unexpected argument".to_string(),
        other => other.to_string(),
    };
    if error.kind() != ErrorKind::UnknownArgument
        && let Some(argument) = strings(ContextKind::InvalidArg).first()
    {
        message.push_str(&format!(" for '{argument}'"));
    }
    let valid = strings(ContextKind::ValidValue);
    if !valid.is_empty() {
        message.push_str(&format!(" (possible values: {})", valid.join(", ")));
    }
    let suggested = strings(ContextKind::SuggestedArg);
    if !suggested.is_empty() {
        message.push_str(&format!("; did you mean {}?", suggested.join(", ")));
    }
    message.push_str("; see 'cipherrun --help'");
    cipherrun::TlsError::InvalidInput { message }
}

/// CLI flag validation describes the user's own arguments.
fn as_user_input_error(error: cipherrun::TlsError) -> cipherrun::TlsError {
    match error {
        cipherrun::TlsError::Other(message) => cipherrun::TlsError::InvalidInput { message },
        other => other,
    }
}

async fn run_cli() -> cipherrun::Result<CommandExit> {
    // Install rustls crypto provider (required for rustls 0.23+)
    install_rustls_provider(cipherrun::utils::rustls_provider::install_default)?;

    let raw_arg_count = std::env::args_os().count();

    // Parse command line arguments
    let mut args = match Args::parse_with_sources() {
        Ok(args) => args,
        Err(error) if error.kind() == clap::error::ErrorKind::DisplayHelp => {
            print!("{error}");
            return Ok(CommandExit::success());
        }
        Err(error) => return Err(clap_parse_error(&error)),
    };

    if raw_arg_count == 1 {
        let mut command = Args::command();
        command.print_help()?;
        println!();
        return Ok(CommandExit::success());
    }

    args.normalize_idn_hostnames()?;

    // Handle --no-colour / --no-color (disable colored output)
    if args.output.no_colour || args.output.no_color {
        args.output.color = 0;
    }

    let _logging_guard = cipherrun::logging::initialize(&args)?;

    let mut command_failure_logged = false;
    let result = async {
        // Validate CLI arguments for conflicting flags
        args.validate().map_err(as_user_input_error)?;

        apply_output_preferences(&args);

        // Handle --version (display version and exit)
        if args.version {
            println!("CipherRun v{}", env!("CARGO_PKG_VERSION"));
            println!("Fast, Modular TLS/SSL Security Scanner");
            println!("Copyright (C) 2025 Marc Rivero (@seifreed)");
            println!("Licensed under GPL-3.0");
            return Ok(CommandExit::success());
        }

        if args.starttls.only {
            let started = std::time::Instant::now();
            let starttls_span = tracing::info_span!("cli.starttls_only", operation = "starttls_only");
            let result = run_starttls_only(&args)
                .instrument(starttls_span.clone())
                .await;
            let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            // Outcome events belong to the operation's span: the OTLP export
            // records events on their span and drops span-less ones.
            let _starttls_span = starttls_span.enter();
            match &result {
                Ok(exit) => {
                    #[rustfmt::skip]
                    info!(event_name = "cli.starttls_only.completed", operation = "starttls_only", duration_ms, exit_code = exit.code(), supported = exit.is_success(), outcome = "complete", "STARTTLS-only operation completed");
                }
                Err(error) => {
                    command_failure_logged = true;
                    log_cli_failure(CliFailure::StarttlsOnly { duration_ms }, error);
                }
            }
            return result;
        }

        // Handle --api-config-example (generate API config example and exit)
        if let Some(config_path) = &args.api_server.config_example {
            #[cfg(feature = "api")]
            {
                use cipherrun::api::ApiConfig;
                let started = std::time::Instant::now();
                let result = ApiConfig::create_example(config_path);
                command_failure_logged |= log_cli_operation(
                    "create_api_config_example",
                    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    &result,
                );
                let token_path = result?;
                println!(
                    "✓ Example API configuration saved to: {}",
                    config_path.display()
                );
                println!("✓ Bootstrap token saved to: {}", token_path.display());
                return Ok(CommandExit::success());
            }

            #[cfg(not(feature = "api"))]
            {
                let _ = config_path;
                return Err(cipherrun::TlsError::ConfigError {
                    message: "API configuration requires the `api` feature".to_string(),
                });
            }
        }

        // Handle --list-compliance (list available frameworks and exit)
        if args.compliance.list_frameworks {
            use cipherrun::compliance::BuiltinFrameworkSource;

            println!("Available Compliance Frameworks:\n");
            let frameworks = BuiltinFrameworkSource::list_frameworks();

            for (id, description) in frameworks {
                println!("  {} - {}", id, description);
                let metadata = BuiltinFrameworkSource::metadata(id)?;
                println!(
                    "    rule pack {} | source {} | sha256 {}",
                    metadata.version, metadata.source.version, metadata.content_sha256
                );
                println!("    {}", metadata.source.url);
            }

            println!("\nUsage: cipherrun --compliance <FRAMEWORK_ID> <TARGET>");
            println!("Example: cipherrun --compliance pci-dss-v4 example.com:443");
            return Ok(CommandExit::success());
        }

        // Handle --db-config-example (generate example config and exit)
        if let Some(config_path) = &args.database.config_example {
            use cipherrun::db::DatabaseConfig;
            let started = std::time::Instant::now();
            let result = DatabaseConfig::create_example_config(config_path);
            command_failure_logged |= log_cli_operation(
                "create_database_config_example",
                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                &result,
            );
            result?;
            println!(
                "✓ Example database configuration saved to: {}",
                config_path.display()
            );
            return Ok(CommandExit::success());
        }

        // Handle --show-ciphers (list ciphers and exit)
        if args.scan.show_ciphers {
            use cipherrun::data::cipher_db;
            println!(
                "CipherRun v{} - Supported Cipher Suites\n",
                env!("CARGO_PKG_VERSION")
            );

            let all_ciphers = cipher_db()?.get_all_ciphers();
            println!("Total: {} cipher suites\n", all_ciphers.len());

            for cipher in all_ciphers {
                println!(
                    "  0x{} - {} / {}",
                    cipher.hexcode, cipher.openssl_name, cipher.iana_name
                );
            }

            return Ok(CommandExit::success());
        }

        // Handle --local (list local OpenSSL ciphers and exit)
        if args.tls.local {
            let started = std::time::Instant::now();
            let result = (|| {
                let openssl = if let Some(path) = &args.tls.openssl_path {
                    OpenSslClient::with_path(path.as_os_str())
                } else {
                    OpenSslClient::new()
                };

                println!("OpenSSL: {}", openssl.get_version()?);
                for cipher in openssl.list_local_ciphers()? {
                    println!("{}", cipher);
                }

                Ok(CommandExit::success())
            })();
            command_failure_logged |= log_cli_operation(
                "list_local_openssl_ciphers",
                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                &result,
            );
            return result;
        }

        // Validate routing before creating command
        CommandRouter::validate_routing(&args)?;

        // Route to appropriate command and execute
        let command = CommandRouter::route(args)?;
        let operation = command.name();
        let start = std::time::Instant::now();
        let command_span = tracing::info_span!("cli.command", operation);
        let result = command.execute().instrument(command_span.clone()).await;
        let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        // The outcome event belongs to the command span, so the OTLP export
        // (which records events on their span) carries it too.
        let _command_span = command_span.enter();
        match &result {
            Ok(exit) => {
                #[rustfmt::skip]
                info!(event_name = "cli.command.finished", operation, duration_ms, exit_code = exit.code(), outcome = "complete");
            }
            Err(error) => {
                command_failure_logged = true;
                log_cli_failure(CliFailure::Command { operation, duration_ms }, error);
            }
        }
        result
    }
    .await;
    if let Err(error) = &result
        && !command_failure_logged
    {
        // A span of its own carries the failure into the OTLP export.
        let _cli_span = tracing::info_span!("cli").entered();
        log_cli_failure(CliFailure::Cli, error);
    }
    result
}

fn log_cli_operation<T>(
    operation: &'static str,
    duration_ms: u64,
    result: &cipherrun::Result<T>,
) -> bool {
    // A span of its own carries the outcome into the OTLP export.
    let _operation_span = tracing::info_span!("cli.operation", operation).entered();
    match result {
        Ok(_) => {
            #[rustfmt::skip]
            info!(event_name = "cli.operation.completed", operation, duration_ms, outcome = "success", "CLI operation completed");
            false
        }
        Err(error) => {
            log_cli_failure(
                CliFailure::Operation {
                    operation,
                    duration_ms,
                },
                error,
            );
            true
        }
    }
}

/// Where a CLI failure was raised; each place has its own event name.
#[derive(Clone, Copy)]
enum CliFailure {
    /// `cli.command.failed`, inside the `cli.command` span.
    Command {
        operation: &'static str,
        duration_ms: u64,
    },
    /// `cli.operation.failed`, inside the `cli.operation` span.
    Operation {
        operation: &'static str,
        duration_ms: u64,
    },
    /// `cli.starttls_only.failed`, inside the `cli.starttls_only` span.
    StarttlsOnly { duration_ms: u64 },
    /// `cli.failed`, a failure outside any command or operation.
    Cli,
}

/// Logs a CLI failure with its redacted reason. A caller error (a rejected
/// flag or target, an unreadable config) is an expected outcome that the
/// `Error:` line explains, so it is a WARN, as `scan.workflow.failed` already
/// logs it; every other failure needs investigation and stays an ERROR.
fn log_cli_failure(failure: CliFailure, error: &cipherrun::TlsError) {
    let error_code = error.observability_code();
    let reason = user_facing_message(error);
    let caller = error.is_caller_error();
    match failure {
        CliFailure::Command {
            operation,
            duration_ms,
        } if caller => {
            #[rustfmt::skip]
            tracing::warn!(event_name = "cli.command.failed", operation, duration_ms, error_type = "TlsError", error_code, error = %reason, outcome = "error",);
        }
        CliFailure::Command {
            operation,
            duration_ms,
        } => {
            #[rustfmt::skip]
            tracing::error!(event_name = "cli.command.failed", operation, duration_ms, error_type = "TlsError", error_code, error = %reason, outcome = "error",);
        }
        CliFailure::Operation {
            operation,
            duration_ms,
        } if caller => {
            #[rustfmt::skip]
            tracing::warn!(event_name = "cli.operation.failed", operation, duration_ms, error_type = "TlsError", error_code, error = %reason, outcome = "error", "CLI operation failed");
        }
        CliFailure::Operation {
            operation,
            duration_ms,
        } => {
            #[rustfmt::skip]
            tracing::error!(event_name = "cli.operation.failed", operation, duration_ms, error_type = "TlsError", error_code, error = %reason, outcome = "error", "CLI operation failed");
        }
        CliFailure::StarttlsOnly { duration_ms } if caller => {
            #[rustfmt::skip]
            tracing::warn!(event_name = "cli.starttls_only.failed", operation = "starttls_only", duration_ms, error_type = "TlsError", error_code, error = %reason, outcome = "error", "STARTTLS-only operation failed");
        }
        CliFailure::StarttlsOnly { duration_ms } => {
            #[rustfmt::skip]
            tracing::error!(event_name = "cli.starttls_only.failed", operation = "starttls_only", duration_ms, error_type = "TlsError", error_code, error = %reason, outcome = "error", "STARTTLS-only operation failed");
        }
        CliFailure::Cli if caller => {
            #[rustfmt::skip]
            tracing::warn!(event_name = "cli.failed", error_type = "TlsError", error_code, error = %reason, "CLI command failed");
        }
        CliFailure::Cli => {
            #[rustfmt::skip]
            tracing::error!(event_name = "cli.failed", error_type = "TlsError", error_code, error = %reason, "CLI command failed");
        }
    }
}

async fn run_starttls_only(args: &Args) -> cipherrun::Result<CommandExit> {
    use cipherrun::scanner::{Scanner, SilentProgressReporter};
    use cipherrun::starttls::StarttlsTester;

    let request = args.to_scan_request()?;
    let protocol =
        request
            .starttls_protocol()
            .ok_or_else(|| cipherrun::TlsError::InvalidInput {
                message: "--starttls-only requires a STARTTLS protocol".to_string(),
            })?;
    if request.target.is_none() {
        return Err(cipherrun::TlsError::InvalidInput {
            message: "--starttls-only requires a target".to_string(),
        });
    }
    // Like every scan export, an existing report is kept unless --overwrite
    // says otherwise; checked before any connection is made.
    if let Some(path) = &args.output.json
        && path.exists()
        && !args.output.overwrite
    {
        return Err(cipherrun::TlsError::InvalidInput {
            message: format!(
                "Refusing to overwrite existing file {} without --overwrite",
                path.display()
            ),
        });
    }
    // Resolve through the scanner so `--ip`, `--resolvers`, `-4`/`-6` and the
    // SSRF policy apply exactly as they do for a full scan.
    let target = Scanner::with_reporter(
        request.clone(),
        std::sync::Arc::new(SilentProgressReporter::new()),
    )?
    .resolve_target()
    .await?;
    request
        .network
        .validate_resolved_ips(&target.ip_addresses)?;

    let mut tester = StarttlsTester::new(target)
        .with_server_mode(request.starttls_server_mode())
        .with_negotiation_hostname(request.starttls.xmpphost.clone());
    if let Some(seconds) = request
        .connection
        .connect_timeout
        .or(request.connection.socket_timeout)
    {
        tester = tester.with_connect_timeout(std::time::Duration::from_secs(seconds));
    }
    let result =
        cipherrun::utils::network_runtime::scope_proxy(request.network.proxy.clone(), async {
            Ok(tester.test_protocol(protocol).await)
        })
        .await?;
    let encoded = if args.output.json_pretty {
        serde_json::to_string_pretty(&result)?
    } else {
        serde_json::to_string(&result)?
    };
    if let Some(path) = &args.output.json {
        std::fs::write(path, format!("{encoded}\n"))?;
    } else {
        println!("{encoded}");
    }

    Ok(if result.starttls_supported {
        CommandExit::success()
    } else {
        CommandExit::failure(CommandExit::OPERATIONAL_FAILURE)
    })
}

/// `--color 0`/`--no-color` force colour off. Other modes leave the choice to
/// `colored`, which disables colour when stdout is not a terminal or
/// `NO_COLOR` is set, and honours `CLICOLOR_FORCE=1`.
fn color_override(mode: u8) -> Option<bool> {
    (mode == 0).then_some(false)
}

fn apply_output_preferences(args: &Args) {
    if let Some(enabled) = color_override(args.output.color) {
        control::set_override(enabled);
    }
}

fn install_rustls_provider<E>(
    install: impl FnOnce() -> std::result::Result<(), E>,
) -> cipherrun::Result<()> {
    install().map_err(|_| {
        cipherrun::TlsError::Other(
            "Failed to install rustls crypto provider (already installed?)".to_string(),
        )
    })
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{
        CliFailure, MAX_USER_FACING_MESSAGE_CHARS, as_user_input_error, clap_parse_error,
        color_override, install_rustls_provider, joined_exit_code, log_cli_failure,
        process_exit_code, redact_secrets, report_cli_failure, run_starttls_only,
        user_facing_message,
    };
    use cipherrun::Args;
    use cipherrun::commands::CommandExit;
    use std::net::TcpListener;

    fn failing_cli() -> std::process::ExitCode {
        std::panic::panic_any("cli task failed")
    }

    #[test]
    fn the_cli_task_keeps_its_exit_code_and_its_panic() {
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let exit = joined_exit_code(
            runtime.block_on(runtime.spawn(async { std::process::ExitCode::from(3) })),
        );
        assert_eq!(
            format!("{exit:?}"),
            format!("{:?}", std::process::ExitCode::from(3))
        );

        let panicked = runtime.block_on(runtime.spawn(async { failing_cli() }));
        let payload =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| joined_exit_code(panicked)))
                .expect_err("the panic continues on the caller's thread");
        assert_eq!(payload.downcast_ref::<&str>(), Some(&"cli task failed"));
    }

    #[test]
    fn only_color_mode_zero_overrides_terminal_detection() {
        assert_eq!(color_override(0), Some(false));
        for mode in 1..=3 {
            assert_eq!(color_override(mode), None, "mode {mode}");
        }
    }

    #[test]
    fn rustls_provider_installation_preserves_success_and_reports_failure() {
        assert!(install_rustls_provider(|| Ok::<_, ()>(())).is_ok());

        let error = install_rustls_provider(|| Err("provider already installed"))
            .expect_err("provider installation failure should be mapped");
        assert!(
            error
                .to_string()
                .contains("Failed to install rustls crypto provider")
        );
    }

    #[tokio::test]
    async fn starttls_only_rejects_missing_protocol_target_and_invalid_ip() {
        let error = run_starttls_only(&Args::default())
            .await
            .expect_err("STARTTLS-only mode requires a protocol");
        assert!(error.to_string().contains("requires a STARTTLS protocol"));

        let mut args = Args::default();
        args.starttls.smtp = true;
        let error = run_starttls_only(&args)
            .await
            .expect_err("STARTTLS-only mode requires a target");
        assert!(error.to_string().contains("requires a target"));

        args.target = Some("example.com".to_string());
        args.ip = Some("invalid-ip".to_string());
        let error = run_starttls_only(&args)
            .await
            .expect_err("invalid IP override should be rejected before connecting");
        assert!(error.to_string().contains("Invalid IP override"));
    }

    #[tokio::test]
    async fn starttls_only_uses_ip_override_and_writes_json_output() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind local port");
        let port = listener.local_addr().expect("read local port").port();
        drop(listener);

        let directory = tempfile::tempdir().expect("create output directory");
        let output_path = directory.path().join("starttls.json");
        let mut args = Args::default();
        args.starttls.smtp = true;
        args.target = Some(format!("example.invalid:{port}"));
        args.ip = Some("127.0.0.1".to_string());
        args.network.allow_private = true;
        args.output.json = Some(output_path.clone());

        let exit = run_starttls_only(&args)
            .await
            .expect("connection failure is represented as a scan result");

        assert!(!exit.is_success());
        let result: serde_json::Value =
            serde_json::from_slice(&std::fs::read(output_path).expect("read STARTTLS JSON output"))
                .expect("STARTTLS result is valid JSON");
        assert_eq!(result["starttls_supported"], false);
    }

    #[tokio::test]
    async fn starttls_only_keeps_an_existing_report_without_overwrite() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind local port");
        let port = listener.local_addr().expect("read local port").port();
        drop(listener);

        let directory = tempfile::tempdir().expect("create output directory");
        let output_path = directory.path().join("starttls.json");
        std::fs::write(&output_path, "old").expect("existing report");
        let mut args = Args::default();
        args.starttls.smtp = true;
        args.target = Some(format!("127.0.0.1:{port}"));
        args.network.allow_private = true;
        args.connection.connect_timeout = Some(1);
        args.output.json = Some(output_path.clone());

        let error = run_starttls_only(&args)
            .await
            .expect_err("an existing report must not be replaced silently");
        assert!(
            error.to_string().contains("Refusing to overwrite"),
            "{error}"
        );
        assert_eq!(std::fs::read_to_string(&output_path).unwrap(), "old");

        args.output.overwrite = true;
        run_starttls_only(&args)
            .await
            .expect("--overwrite replaces the report");
        let result: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&output_path).expect("read STARTTLS JSON"))
                .expect("STARTTLS result is valid JSON");
        assert_eq!(result["starttls_supported"], false);
    }

    #[tokio::test]
    async fn starttls_only_resolves_target_and_writes_pretty_json() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind local port");
        let port = listener.local_addr().expect("read local port").port();
        drop(listener);

        let directory = tempfile::tempdir().expect("create output directory");
        let output_path = directory.path().join("starttls.json");
        let mut args = Args::default();
        args.starttls.smtp = true;
        args.target = Some(format!("127.0.0.1:{port}"));
        args.network.allow_private = true;
        args.connection.connect_timeout = Some(1);
        args.output.json_pretty = true;
        args.output.json = Some(output_path.clone());

        let exit = run_starttls_only(&args)
            .await
            .expect("connection failure is represented as a scan result");

        assert!(!exit.is_success());
        let output = std::fs::read_to_string(output_path).expect("read STARTTLS JSON output");
        assert!(output.contains("\n  \"starttls_supported\""));
        let result: serde_json::Value =
            serde_json::from_str(&output).expect("pretty STARTTLS result is valid JSON");
        assert_eq!(result["starttls_supported"], false);
    }

    #[tokio::test]
    async fn starttls_only_honours_ip_family_filter() {
        let mut args = Args::default();
        args.starttls.smtp = true;
        args.target = Some("127.0.0.1:25".to_string());
        args.network.allow_private = true;
        args.network.ipv6_only = true;

        let error = run_starttls_only(&args)
            .await
            .expect_err("-6 must drop the IPv4-only target instead of connecting to it");

        assert!(error.to_string().contains("No IPv6 addresses"));
    }

    #[test]
    fn process_exit_code_maps_negative_and_out_of_range_codes() {
        assert_eq!(process_exit_code(CommandExit::success()), 0);
        assert_eq!(process_exit_code(CommandExit::policy_failure()), 3);
        assert_eq!(process_exit_code(CommandExit::failure(-7)), 1);
        assert_eq!(process_exit_code(CommandExit::failure(4096)), 255);
    }

    #[derive(Clone)]
    struct CapturedLog(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CapturedLog {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .expect("log buffer lock")
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedLog {
        type Writer = CapturedLog;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    #[test]
    fn cli_failure_is_not_logged_twice_once_logging_is_initialized() {
        let buffer = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_ansi(false)
            .with_writer(CapturedLog(buffer.clone()))
            .finish();
        let error = cipherrun::TlsError::Other("secret.internal detail".to_string());

        // run_cli owns the structured event; main must not repeat it.
        tracing::subscriber::with_default(subscriber, || report_cli_failure(&error, true, false));
        // Without logging the failure goes to stderr and must not panic.
        report_cli_failure(&error, false, false);

        assert!(buffer.lock().expect("log buffer lock").is_empty());
    }

    #[test]
    fn cli_failures_from_caller_input_are_warnings_and_others_errors() {
        // A rejected flag or target was an ERROR at the CLI boundary while
        // scan.workflow.failed logged the same failure as a WARN.
        let buffer = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_ansi(false)
            .with_writer(CapturedLog(buffer.clone()))
            .finish();
        let failures = [
            CliFailure::Command {
                operation: "ScanCommand",
                duration_ms: 1,
            },
            CliFailure::Operation {
                operation: "create_api_config_example",
                duration_ms: 1,
            },
            CliFailure::StarttlsOnly { duration_ms: 1 },
            CliFailure::Cli,
        ];
        let caller = cipherrun::TlsError::InvalidInput {
            message: "conflicting ports".to_string(),
        };
        let config = cipherrun::TlsError::ConfigError {
            message: "unknown key".to_string(),
        };
        let internal = cipherrun::TlsError::DatabaseError("password=hidden".to_string());
        tracing::subscriber::with_default(subscriber, || {
            for failure in failures {
                log_cli_failure(failure, &caller);
                log_cli_failure(failure, &config);
                log_cli_failure(failure, &internal);
            }
        });

        let output = String::from_utf8(buffer.lock().expect("log buffer lock").clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        let names = [
            "cli.command.failed",
            "cli.operation.failed",
            "cli.starttls_only.failed",
            "cli.failed",
        ];
        assert_eq!(events.len(), 12, "{output}");
        for (index, event) in events.iter().enumerate() {
            let (level, code) = match index % 3 {
                0 => ("WARN", "invalid_input"),
                1 => ("WARN", "configuration_error"),
                _ => ("ERROR", "database_error"),
            };
            assert_eq!(event["fields"]["event_name"], names[index / 3], "{event}");
            assert_eq!(event["level"], level, "{event}");
            assert_eq!(event["fields"]["error_code"], code, "{event}");
        }
        assert!(!output.contains("hidden"), "{output}");
    }

    #[test]
    fn every_cli_failure_is_explained_on_stderr() {
        let invalid = cipherrun::TlsError::InvalidInput {
            message: "Cannot combine --append with --overwrite".to_string(),
        };
        assert_eq!(
            user_facing_message(&invalid),
            "Cannot combine --append with --overwrite"
        );
        let internal = cipherrun::TlsError::DatabaseError("password=hidden".to_string());
        assert_eq!(
            user_facing_message(&internal),
            "Database error: password=***"
        );
        // Both logging states print the explanation without panicking.
        report_cli_failure(&invalid, true, false);
        report_cli_failure(&invalid, false, false);
        // JSON logs keep stderr machine-readable.
        report_cli_failure(&invalid, true, true);
        // Before logging exists, JSON mode still says that the run failed.
        report_cli_failure(&invalid, false, true);
    }

    #[test]
    fn a_failure_before_logging_is_a_json_event_that_says_why() {
        let invalid = cipherrun::TlsError::InvalidInput {
            message: "invalid value for '--all <ALL>'".to_string(),
        };
        let event: serde_json::Value =
            serde_json::from_str(&super::pre_logging_failure_event(&invalid)).unwrap();
        assert_eq!(event["level"], "WARN");
        assert_eq!(event["fields"]["event_name"], "cli.failed");
        assert_eq!(event["fields"]["error_code"], invalid.observability_code());
        assert_eq!(event["fields"]["error"], "invalid value for '--all <ALL>'");
        assert!(event["timestamp"].as_str().unwrap().ends_with('Z'));

        let internal = cipherrun::TlsError::DatabaseError("password=hidden".to_string());
        let event: serde_json::Value =
            serde_json::from_str(&super::pre_logging_failure_event(&internal)).unwrap();
        assert_eq!(event["level"], "ERROR");
        assert_eq!(event["fields"]["error"], "Database error: password=***");
    }

    #[test]
    fn user_supplied_file_errors_are_explained_to_the_user() {
        let missing = || std::io::Error::new(std::io::ErrorKind::NotFound, "No such file");
        let io = cipherrun::TlsError::IoError { source: missing() };
        assert_eq!(user_facing_message(&io), "I/O error: No such file");
        let fs = cipherrun::TlsError::FileSystemError {
            path: "/nx.toml".to_string(),
            source: missing(),
        };
        assert!(user_facing_message(&fs).contains("/nx.toml"));
        let mtls = cipherrun::TlsError::MtlsError {
            message: "Encrypted private key requires --pkpass".to_string(),
        };
        assert!(user_facing_message(&mtls).contains("--pkpass"));
        let database = cipherrun::TlsError::DatabaseError("postgres://u:secret@h".to_string());
        assert_eq!(
            user_facing_message(&database),
            "Database error: postgres://***@h"
        );
    }

    #[test]
    fn probe_failures_are_explained_to_the_user() {
        let failed = cipherrun::TlsError::ProbeFailed {
            probe: "SSH probe",
            target: "host.test:22".to_string(),
            reason: "connection refused".to_string(),
        };
        assert_eq!(
            user_facing_message(&failed),
            "SSH probe of host.test:22 failed: connection refused"
        );
        assert_eq!(failed.observability_code(), "probe_failed");
    }

    #[test]
    fn dns_failures_for_the_target_are_explained_to_the_user() {
        let dns = cipherrun::TlsError::DnsResolutionFailed {
            hostname: "nonexistent.invalid".to_string(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "no record found"),
        };
        assert_eq!(
            user_facing_message(&dns),
            "DNS resolution failed for nonexistent.invalid: no record found"
        );
    }

    #[test]
    fn config_and_database_failures_are_explained_without_secrets() {
        let config = cipherrun::TlsError::ConfigError {
            message: "Failed to parse policy.yaml: missing field `rules` at line 3".to_string(),
        };
        assert_eq!(
            user_facing_message(&config),
            "Invalid configuration: Failed to parse policy.yaml: missing field `rules` at line 3"
        );
        let parse = cipherrun::TlsError::ParseError {
            message: "expected `=` at line 1 column 5".to_string(),
        };
        assert_eq!(
            user_facing_message(&parse),
            "Parse error: expected `=` at line 1 column 5"
        );
        let connect = cipherrun::TlsError::DatabaseError(
            "connect to postgresql://scanner:Sup3r$ecret@db.internal:5432/cipherrun failed: \
             password=\"two words\" token: abc123 api_key=k1; Bearer eyJ.x-y"
                .to_string(),
        );
        let message = user_facing_message(&connect);
        assert_eq!(
            message,
            "Database error: connect to postgresql://***@db.internal:5432/cipherrun failed: \
             password=*** token: *** api_key=***; Bearer ***"
        );
        for secret in ["Sup3r", "two words", "abc123", "k1;", "eyJ"] {
            assert!(!message.contains(secret), "{secret} leaked: {message}");
        }
    }

    #[test]
    fn server_controlled_text_cannot_inject_terminal_output() {
        let reply = cipherrun::TlsError::UnexpectedResponse {
            details: format!("220 hi\rError: fake\u{1b}[2J{}", "x".repeat(2000)),
        };
        let message = user_facing_message(&reply);
        assert!(
            message.starts_with("Unexpected server response: 220 hi\\rError: fake\\u{1b}[2J"),
            "{message}"
        );
        assert!(!message.chars().any(char::is_control), "{message}");
        assert!(message.ends_with("..."));
        // The cap counts characters of the original text.
        let prefix = "Unexpected server response: 220 hi\rError: fake\u{1b}[2J";
        assert_eq!(
            message.trim_end_matches("...").matches('x').count()
                - "Unexpected".matches('x').count(),
            MAX_USER_FACING_MESSAGE_CHARS - prefix.chars().count()
        );
        // A TOML parse error quotes the unterminated line; its value is hidden
        // and the snippet keeps its line breaks.
        let toml = cipherrun::TlsError::ConfigError {
            message:
                "TOML parse error at line 2\n2 | password = \"Sup3r\n  | ^\ninvalid basic string"
                    .to_string(),
        };
        assert_eq!(
            user_facing_message(&toml),
            "Invalid configuration: TOML parse error at line 2\n2 | password = ***\n  | ^\ninvalid basic string"
        );
        let keys = cipherrun::TlsError::ConfigError {
            message: "1 | api_keys = [\"k-1\", \"k-2\"]\n2 | webhook_url: https://hooks.test/T/B/x\nAuthorization: Basic dTpw"
                .to_string(),
        };
        assert_eq!(
            user_facing_message(&keys),
            "Invalid configuration: 1 | api_keys = ***\n2 | webhook_url: ***\nAuthorization: ***"
        );
        let plain = cipherrun::TlsError::Other("https://example.test/a b@c".to_string());
        assert_eq!(user_facing_message(&plain), "https://example.test/a b@c");
    }

    #[test]
    fn url_userinfo_is_redacted_up_to_the_last_at_sign() {
        for (text, expected) in [
            // A malformed URL with `/`, `?` or `#` in the password.
            ("socks5://u:pa/ss@h:1080", "socks5://***@h:1080"),
            ("http://u:p?w#x@proxy.test", "http://***@proxy.test"),
            // An unencoded `@` in the password: the host follows the last one.
            ("postgres://u:p@ss@db.test/x", "postgres://***@db.test/x"),
            // Percent-encoded userinfo.
            ("https://u%40corp:p%2Fw%40@h.test", "https://***@h.test"),
            // A username only, and an empty password.
            ("ftp://anonymous@h.test", "ftp://***@h.test"),
            ("redis://:@h.test", "redis://***@h.test"),
            // Quoted and followed by more text.
            (
                "invalid proxy 'socks5://u:pa/ss@h': bad",
                "invalid proxy 'socks5://***@h': bad",
            ),
            // A path containing `@` cannot be told from a malformed password.
            ("https://example.test/a@b", "https://***@b"),
            // Each URL of a message is redacted on its own.
            (
                "http://a:x@h1 and\nhttp://b:y/z@h2",
                "http://***@h1 and\nhttp://***@h2",
            ),
        ] {
            let message = redact_secrets(text);
            assert_eq!(message, expected, "{text}");
            for secret in ["pa/ss", "p?w", "p@ss", "p%2F", ":x@", "y/z"] {
                assert!(!message.contains(secret), "{secret} leaked: {message}");
            }
        }
    }

    #[test]
    fn clap_parse_errors_are_explained_to_the_user() {
        let explain = |argv: &[&str]| {
            let error = cipherrun::Args::parse_with_sources_from(argv.iter().copied())
                .expect_err("command line must be rejected");
            user_facing_message(&clap_parse_error(&error))
        };

        let message = explain(&["cipherrun", "--fail-on", "s3cret-value"]);
        assert!(
            message.starts_with("invalid value for '--fail-on <SEVERITY>'"),
            "{message}"
        );
        assert!(message.contains("possible values: info, low, medium, high, critical"));
        assert!(!message.contains("s3cret-value"), "{message}");

        let message = explain(&["cipherrun", "--bugz=s3cret"]);
        assert!(message.starts_with("unexpected argument"), "{message}");
        assert!(message.contains("did you mean --bugs?"), "{message}");
        assert!(!message.contains("s3cret"), "{message}");

        let message = explain(&["cipherrun", "--api-port"]);
        assert!(message.contains("'--api-port <PORT>'"), "{message}");

        let message = explain(&["cipherrun", "--history-limit", "s3cret"]);
        assert!(message.contains("'--history-limit <COUNT>'"), "{message}");
        assert!(!message.contains("s3cret"), "{message}");
    }

    #[test]
    fn validation_failures_become_user_input_errors() {
        let converted = as_user_input_error(cipherrun::TlsError::Other("bad flags".to_string()));
        assert!(matches!(
            converted,
            cipherrun::TlsError::InvalidInput { ref message } if message == "bad flags"
        ));
        let untouched = as_user_input_error(cipherrun::TlsError::DatabaseError("db".to_string()));
        assert!(matches!(untouched, cipherrun::TlsError::DatabaseError(_)));
    }

    #[tokio::test]
    async fn starttls_only_success_prints_compact_json_to_stdout() {
        use std::io::{BufRead, BufReader, Write};

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind local SMTP port");
        let port = listener.local_addr().expect("read SMTP port").port();
        let server = std::thread::spawn(move || {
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

        let mut args = Args::default();
        args.starttls.smtp = true;
        args.target = Some(format!("127.0.0.1:{port}"));
        args.network.allow_private = true;

        let exit = run_starttls_only(&args)
            .await
            .expect("successful STARTTLS negotiation completes");
        server.join().expect("local SMTP fixture should complete");
        assert!(exit.is_success());
    }
}
