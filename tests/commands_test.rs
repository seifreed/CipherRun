// Copyright (c) 2025 Marc Rivero López
// Licensed under GPLv3. See LICENSE file for details.
// This test suite validates real code behavior without mocks or stubs.

//! Commands Module Integration Tests
//!
//! Tests the Command Pattern implementation for CipherRun's operational modes.
//! This test suite validates:
//! - Command creation and naming
//! - Command router logic and priority-based routing
//! - Argument validation and conflict detection
//! - Each command type can be instantiated correctly
//!
//! All tests use real Args structures and actual command implementations.

use cipherrun::Args;
use cipherrun::cli::{CipherRunSubcommand, DatabaseArgs, NetworkArgs, OutputArgs, StarttlsArgs};
use cipherrun::commands::{
    AnalyticsCommand, ApiServerCommand, Command, CommandRouter, CtLogsCommand, DatabaseCommand,
    MassScanCommand, MonitorCommand, MxTestCommand, ScanCommand,
};
use std::path::PathBuf;

fn build_args(configure: impl FnOnce(&mut Args)) -> Args {
    let mut args = Args::default();
    configure(&mut args);
    args
}

fn route_name(args: Args) -> String {
    CommandRouter::route(args).unwrap().name().to_string()
}

fn assert_route_name(args: Args, expected: &str) {
    assert_eq!(route_name(args), expected);
}

fn validate_ok(args: Args) {
    assert!(CommandRouter::validate_routing(&args).is_ok());
}

fn validate_err(args: Args) -> String {
    CommandRouter::validate_routing(&args)
        .unwrap_err()
        .to_string()
}

// ============================================================================
// Command Creation and Naming Tests
// ============================================================================

#[test]
fn test_scan_command_creation_and_name() {
    let args = Args::default();
    let cmd = ScanCommand::new(args);
    assert_eq!(cmd.name(), "ScanCommand");
}

#[test]
fn test_mass_scan_command_creation_and_name() {
    let args = build_args(|args| {
        args.input_file = Some(PathBuf::from("targets.txt"));
    });
    let cmd = MassScanCommand::new(args);
    assert_eq!(cmd.name(), "MassScanCommand");
}

#[test]
fn test_analytics_command_creation_and_name() {
    let args = build_args(|args| {
        args.compare = Some("1:2".to_string());
    });
    let cmd = AnalyticsCommand::new(args);
    assert_eq!(cmd.name(), "AnalyticsCommand");
}

#[test]
fn test_database_command_creation_and_name() {
    let args = build_args(|args| {
        args.database.init = true;
    });
    let cmd = DatabaseCommand::new(args);
    assert_eq!(cmd.name(), "DatabaseCommand");
}

#[test]
fn test_monitor_command_creation_and_name() {
    let args = build_args(|args| {
        args.monitoring.enable = true;
    });
    let cmd = MonitorCommand::new(args);
    assert_eq!(cmd.name(), "MonitorCommand");
}

#[test]
fn test_api_server_command_creation_and_name() {
    let args = build_args(|args| {
        args.api_server.enable = true;
    });
    let cmd = ApiServerCommand::new(args);
    assert_eq!(cmd.name(), "ApiServerCommand");
}

#[test]
fn test_ct_logs_command_creation_and_name() {
    let args = build_args(|args| {
        args.ct_logs.enable = true;
    });
    let cmd = CtLogsCommand::new(args);
    assert_eq!(cmd.name(), "CtLogsCommand");
}

#[test]
fn test_mx_test_command_creation_and_name() {
    let args = build_args(|args| {
        args.mx_domain = Some("example.com".to_string());
    });
    let cmd = MxTestCommand::new(args);
    assert_eq!(cmd.name(), "MxTestCommand");
}

// ============================================================================
// CommandRouter: Basic Routing Tests
// ============================================================================

#[test]
fn test_router_priority_1_api_server() {
    assert_route_name(
        build_args(|args| args.api_server.enable = true),
        "ApiServerCommand",
    );
}

#[test]
fn test_router_routes_every_subcommand() {
    for (subcommand, expected) in [
        (
            CipherRunSubcommand::Pqc {
                ssh: None,
                vpn: None,
                code: None,
                ssh_host: None,
                ssh_port: None,
                json: false,
            },
            "PqcScanCommand",
        ),
        (
            CipherRunSubcommand::Diff {
                previous: "previous.json".into(),
                current: "current.json".into(),
                json: true,
            },
            "ScanDiffCommand",
        ),
        (
            CipherRunSubcommand::Schema {
                output: None,
                overwrite: false,
            },
            "SchemaCommand",
        ),
        (
            CipherRunSubcommand::Remediate {
                input: "scan.json".into(),
                format: "nginx".to_string(),
                output: Some("nginx.conf".into()),
                overwrite: true,
            },
            "RemediationCommand",
        ),
    ] {
        assert_route_name(
            build_args(|args| args.subcommand = Some(subcommand)),
            expected,
        );
    }
}

#[test]
fn test_router_rejects_invalid_worker_configuration() {
    for (args, expected) in [
        (
            build_args(|args| {
                args.api_server.enable = true;
                args.api_server.worker = true;
            }),
            "Cannot combine --serve and --worker",
        ),
        (
            build_args(|args| args.api_server.worker = true),
            "--worker requires --api-config",
        ),
        (
            build_args(|args| {
                args.api_server.worker = true;
                args.api_server.config = Some(PathBuf::from("api.toml"));
            }),
            "--worker requires --db-config",
        ),
    ] {
        let error = CommandRouter::route(args)
            .err()
            .expect("invalid worker config");
        assert!(error.to_string().contains(expected));
    }
}

#[test]
fn test_router_routes_valid_worker_configuration() {
    assert_route_name(
        build_args(|args| {
            args.api_server.worker = true;
            args.api_server.config = Some(PathBuf::from("api.toml"));
            args.database.config = Some(PathBuf::from("database.toml"));
        }),
        "WorkerCommand",
    );
}

#[test]
fn test_router_priority_2_monitor_with_enable() {
    assert_route_name(
        build_args(|args| args.monitoring.enable = true),
        "MonitorCommand",
    );
}

#[test]
fn test_router_priority_2_monitor_with_test_alert() {
    assert_route_name(
        build_args(|args| args.monitoring.test_alert = true),
        "MonitorCommand",
    );
}

#[test]
fn test_router_priority_3_ct_logs() {
    assert_route_name(
        build_args(|args| args.ct_logs.enable = true),
        "CtLogsCommand",
    );
}

#[test]
fn test_router_priority_4_analytics_compare() {
    assert_route_name(
        build_args(|args| args.compare = Some("1:2".to_string())),
        "AnalyticsCommand",
    );
}

#[test]
fn test_router_priority_4_analytics_changes() {
    assert_route_name(
        build_args(|args| args.changes = Some("example.com:443:30".to_string())),
        "AnalyticsCommand",
    );
}

#[test]
fn test_router_priority_4_analytics_trends() {
    assert_route_name(
        build_args(|args| args.trends = Some("example.com:443:30".to_string())),
        "AnalyticsCommand",
    );
}

#[test]
fn test_router_priority_4_analytics_dashboard() {
    assert_route_name(
        build_args(|args| args.dashboard = Some("example.com:443:30".to_string())),
        "AnalyticsCommand",
    );
}

#[test]
fn test_router_priority_5_database_init_only() {
    assert_route_name(
        build_args(|args| args.database.init = true),
        "DatabaseCommand",
    );
}

#[test]
fn test_router_priority_5_database_cleanup_only() {
    assert_route_name(
        build_args(|args| args.database.cleanup_days = Some(30)),
        "DatabaseCommand",
    );
}

#[test]
fn test_router_priority_5_database_history_only() {
    assert_route_name(
        build_args(|args| args.database.history = Some("example.com:443".to_string())),
        "DatabaseCommand",
    );
}

#[test]
fn test_router_rejects_database_action_with_target() {
    let err = CommandRouter::route(build_args(|args| {
        args.database.init = true;
        args.target = Some("example.com:443".to_string());
    }));
    assert!(err.is_err());
}

#[test]
fn test_router_priority_6_mx_test() {
    assert_route_name(
        build_args(|args| args.mx_domain = Some("example.com".to_string())),
        "MxTestCommand",
    );
}

#[test]
fn test_router_priority_7_mass_scan() {
    assert_route_name(
        build_args(|args| args.input_file = Some(PathBuf::from("targets.txt"))),
        "MassScanCommand",
    );
}

#[test]
fn test_router_priority_8_scan_with_target() {
    assert_route_name(
        build_args(|args| args.target = Some("example.com:443".to_string())),
        "ScanCommand",
    );
}

// ============================================================================
// CommandRouter: Priority Override Tests
// ============================================================================

#[test]
fn test_router_rejects_api_server_and_monitor() {
    let err = CommandRouter::route(build_args(|args| {
        args.api_server.enable = true;
        args.monitoring.enable = true;
    }));
    assert!(err.is_err());
}

#[test]
fn test_router_rejects_monitor_and_ct_logs() {
    let err = CommandRouter::route(build_args(|args| {
        args.monitoring.enable = true;
        args.ct_logs.enable = true;
    }));
    assert!(err.is_err());
}

#[test]
fn test_router_rejects_ct_logs_and_analytics() {
    let err = CommandRouter::route(build_args(|args| {
        args.ct_logs.enable = true;
        args.compare = Some("1:2".to_string());
    }));
    assert!(err.is_err());
}

#[test]
fn test_router_rejects_analytics_and_database() {
    let err = CommandRouter::route(build_args(|args| {
        args.compare = Some("1:2".to_string());
        args.database.init = true;
    }));
    assert!(err.is_err());
}

#[test]
fn test_router_rejects_mx_and_target() {
    let err = CommandRouter::route(build_args(|args| {
        args.mx_domain = Some("example.com".to_string());
        args.target = Some("example.com:443".to_string());
    }));
    assert!(err.is_err());
}

#[test]
fn test_router_rejects_mass_scan_and_target() {
    let err = CommandRouter::route(build_args(|args| {
        args.input_file = Some(PathBuf::from("targets.txt"));
        args.target = Some("example.com:443".to_string());
    }));
    assert!(err.is_err());
}

#[test]
fn test_router_uses_anycast_for_all_ip_scan() {
    assert_route_name(
        build_args(|args| {
            args.target = Some("example.com:443".to_string());
            args.network.scan_all_ips = true;
        }),
        "AnycastScanCommand",
    );
}

// ============================================================================
// CommandRouter: Validation Tests - Conflicting Modes
// ============================================================================

#[test]
fn test_validate_api_server_and_monitor_conflict() {
    let error = validate_err(build_args(|args| {
        args.api_server.enable = true;
        args.monitoring.enable = true;
    }));
    assert!(error.contains("Cannot combine multiple operational modes"));
}

#[test]
fn test_validate_api_server_and_ct_logs_conflict() {
    let _ = validate_err(build_args(|args| {
        args.api_server.enable = true;
        args.ct_logs.enable = true;
    }));
}

#[test]
fn test_validate_api_server_and_analytics_conflict() {
    let _ = validate_err(build_args(|args| {
        args.api_server.enable = true;
        args.compare = Some("1:2".to_string());
    }));
}

#[test]
fn test_validate_monitor_and_ct_logs_conflict() {
    let _ = validate_err(build_args(|args| {
        args.monitoring.enable = true;
        args.ct_logs.enable = true;
    }));
}

#[test]
fn test_validate_monitor_and_analytics_conflict() {
    let _ = validate_err(build_args(|args| {
        args.monitoring.enable = true;
        args.changes = Some("example.com:443:30".to_string());
    }));
}

#[test]
fn test_validate_ct_logs_and_analytics_conflict() {
    let _ = validate_err(build_args(|args| {
        args.ct_logs.enable = true;
        args.trends = Some("example.com:443:30".to_string());
    }));
}

#[test]
fn test_validate_ct_logs_beginning_and_index_conflict() {
    let error = validate_err(build_args(|args| {
        args.ct_logs.enable = true;
        args.ct_logs.beginning = true;
        args.ct_logs.index = vec!["google=123".to_string()];
    }));
    assert!(error.contains("Cannot combine --ct-beginning with --ct-index"));
}

#[test]
fn test_validate_test_alert_and_api_server_conflict() {
    let _ = validate_err(build_args(|args| {
        args.monitoring.test_alert = true;
        args.api_server.enable = true;
    }));
}

// ============================================================================
// CommandRouter: Validation Tests - Scanning Mode Conflicts
// ============================================================================

#[test]
fn test_validate_mx_and_file_conflict() {
    let error = validate_err(build_args(|args| {
        args.mx_domain = Some("example.com".to_string());
        args.input_file = Some(PathBuf::from("targets.txt"));
    }));
    assert!(error.contains("Cannot use --mx with --file"));
}

#[test]
fn test_validate_mx_and_target_conflict() {
    let error = validate_err(build_args(|args| {
        args.mx_domain = Some("example.com".to_string());
        args.target = Some("example.com:443".to_string());
    }));
    assert!(error.contains("Cannot use --mx with a scan target"));
}

#[test]
fn test_validate_target_and_file_conflict() {
    let error = validate_err(build_args(|args| {
        args.target = Some("example.com:443".to_string());
        args.input_file = Some(PathBuf::from("targets.txt"));
    }));
    assert!(error.contains("Cannot specify both target and --file"));
}

#[test]
fn test_validate_rejects_multiple_mass_scan_sources() {
    let error = validate_err(build_args(|args| {
        args.input_file = Some(PathBuf::from("targets.txt"));
        args.cidr = Some("192.0.2.0/24".to_string());
    }));
    assert!(error.contains("Cannot combine --file, --asn, and --cidr"));
}

// ============================================================================
// CommandRouter: Validation Tests - Valid Combinations
// ============================================================================

#[test]
fn test_validate_scan_with_database_storage() {
    validate_ok(build_args(|args| {
        args.target = Some("example.com:443".to_string());
        args.database.store_results = true;
    }));
}

#[test]
fn test_validate_single_scan_with_ci_artifacts() {
    let args = Args::parse_with_sources_from([
        "cipherrun",
        "--sarif",
        "results.sarif",
        "--junit",
        "results.junit.xml",
        "example.com:443",
    ])
    .unwrap();
    assert!(args.validate().is_ok());
    validate_ok(args);
}

#[test]
fn test_baseline_is_limited_to_single_target_and_mx_scans() {
    let single = Args::parse_with_sources_from([
        "cipherrun",
        "--baseline",
        "baseline.json",
        "example.com:443",
    ])
    .unwrap();
    assert!(single.validate().is_ok());

    // A --mx baseline is a --mx JSON result.
    let mx = Args::parse_with_sources_from([
        "cipherrun",
        "--baseline",
        "mx-baseline.json",
        "--mx",
        "example.com",
    ])
    .unwrap();
    assert!(mx.validate().is_ok());

    let mass = Args::parse_with_sources_from([
        "cipherrun",
        "--baseline",
        "baseline.json",
        "--file",
        "targets.txt",
    ])
    .unwrap();
    assert!(
        mass.validate()
            .unwrap_err()
            .to_string()
            .contains("only supported for a single-target or --mx scan")
    );
}

#[test]
fn test_validate_mass_scan_with_parallel() {
    validate_ok(build_args(|args| {
        args.input_file = Some(PathBuf::from("targets.txt"));
        args.network.parallel = true;
    }));
}

#[test]
fn test_validate_rejects_remaining_incompatible_cli_options() {
    let assert_rejected = |args: Args, expected: &str| {
        let mut args = args;
        args.compliance.format = "terminal".to_string();
        args.compliance.policy_format = "terminal".to_string();
        let error = args
            .validate()
            .expect_err("incompatible options must be rejected");
        assert!(
            error.to_string().contains(expected),
            "expected {expected:?}, got {error}"
        );
    };

    assert_rejected(
        Args {
            mx_domain: Some("example..test".to_string()),
            ..Default::default()
        },
        "Invalid hostname",
    );
    assert_rejected(
        Args {
            network: NetworkArgs {
                scan_all_ips: true,
                first_ip_only: true,
                ..Default::default()
            },
            target: Some("example.com".to_string()),
            ..Default::default()
        },
        "Cannot use --scan-all-ips with --first-ip-only",
    );
    assert_rejected(
        Args {
            database: DatabaseArgs {
                history: Some("example.com:443".to_string()),
                history_limit: 0,
                ..Default::default()
            },
            ..Default::default()
        },
        "--history-limit must be positive",
    );
    assert_rejected(
        Args {
            database: DatabaseArgs {
                cleanup_days: Some(-1),
                ..Default::default()
            },
            ..Default::default()
        },
        "--cleanup-days cannot be negative",
    );
    assert_rejected(
        Args {
            starttls: StarttlsArgs {
                xmpphost: Some("invalid..example".to_string()),
                ..Default::default()
            },
            ..Default::default()
        },
        "Invalid hostname",
    );
    assert_rejected(
        Args {
            starttls: StarttlsArgs {
                xmpphost: Some("xmpp.example.com.".to_string()),
                ..Default::default()
            },
            ..Default::default()
        },
        "--xmpphost must not include a trailing dot",
    );
    assert_rejected(
        Args {
            starttls: StarttlsArgs {
                xmpphost: Some("xmpp.example.com".to_string()),
                ..Default::default()
            },
            ..Default::default()
        },
        "--xmpphost requires an XMPP STARTTLS mode",
    );
    assert_rejected(
        Args {
            output: OutputArgs {
                append: true,
                overwrite: true,
                ..Default::default()
            },
            ..Default::default()
        },
        "Cannot combine --append with --overwrite",
    );
    assert_rejected(
        Args {
            input_file: Some(PathBuf::from("targets.txt")),
            output: OutputArgs {
                csv: Some(PathBuf::from("results.csv")),
                ..Default::default()
            },
            ..Default::default()
        },
        "Mass scan only supports JSON collection export",
    );

    for output in [
        OutputArgs {
            html: Some(PathBuf::from("results.html")),
            ..Default::default()
        },
        OutputArgs {
            xml: Some(PathBuf::from("results.xml")),
            ..Default::default()
        },
        OutputArgs {
            sarif: Some(PathBuf::from("results.sarif")),
            ..Default::default()
        },
        OutputArgs {
            junit: Some(PathBuf::from("results.junit.xml")),
            ..Default::default()
        },
    ] {
        assert_rejected(
            Args {
                input_file: Some(PathBuf::from("targets.txt")),
                output,
                ..Default::default()
            },
            "Mass scan only supports JSON collection export",
        );
    }
}

#[test]
fn test_validate_mx_with_parallel() {
    validate_ok(build_args(|args| {
        args.mx_domain = Some("example.com".to_string());
        args.network.parallel = true;
    }));
}

#[test]
fn test_validate_api_server_standalone() {
    validate_ok(build_args(|args| args.api_server.enable = true));
}

#[test]
fn test_api_server_rejects_local_private_network_exceptions() {
    // The API server takes its scan scope from the API config, never from
    // the local CLI's private-network opt-ins.
    let args = Args::parse_with_sources_from(["cipherrun", "--serve", "--allow-private"]).unwrap();
    assert!(
        args.validate()
            .unwrap_err()
            .to_string()
            .contains("--allow-private is not supported with --serve")
    );
}

#[test]
fn test_validate_monitor_standalone() {
    validate_ok(build_args(|args| args.monitoring.enable = true));
}

#[test]
fn test_validate_ct_logs_standalone() {
    validate_ok(build_args(|args| args.ct_logs.enable = true));
}

#[test]
fn test_validate_ct_logs_allows_ct_json() {
    validate_ok(build_args(|args| {
        args.ct_logs.enable = true;
        args.ct_logs.json = true;
    }));
}

#[test]
fn test_validate_api_server_rejects_output_artifact_options() {
    let err = validate_err(build_args(|args| {
        args.api_server.enable = true;
        args.output.output_all = Some(PathBuf::from("api-output"));
    }));
    assert!(err.contains("do not support scan output artifact options"));
}

#[test]
fn test_validate_monitor_rejects_output_artifact_options() {
    let err = validate_err(build_args(|args| {
        args.monitoring.enable = true;
        args.output.json_pretty = true;
    }));
    assert!(err.contains("do not support scan output artifact options"));
}

#[test]
fn test_validate_ct_logs_rejects_global_output_artifact_options() {
    let err = validate_err(build_args(|args| {
        args.ct_logs.enable = true;
        args.output.json = Some(PathBuf::from("ct.json"));
    }));
    assert!(err.contains("do not support scan output artifact options"));
}

#[test]
fn test_validate_database_init_standalone() {
    validate_ok(build_args(|args| args.database.init = true));
}

#[test]
fn test_validate_database_action_rejects_output_artifact_options() {
    let err = validate_err(build_args(|args| {
        args.database.init = true;
        args.output.json = Some(PathBuf::from("db.json"));
    }));
    assert!(err.contains("do not support scan output artifact options"));
}

#[test]
fn test_validate_analytics_compare_standalone() {
    validate_ok(build_args(|args| args.compare = Some("1:2".to_string())));
}

#[test]
fn test_validate_analytics_rejects_csv_export() {
    let err = validate_err(build_args(|args| {
        args.compare = Some("1:2".to_string());
        args.output.csv = Some(PathBuf::from("analytics.csv"));
    }));
    assert!(err.contains("CSV/HTML/XML"));
}

#[test]
fn test_validate_empty_args() {
    assert!(CommandRouter::validate_routing(&Args::default()).is_err());
}

// ============================================================================
// CommandRouter: Analytics Argument Format Tests
// ============================================================================

#[test]
fn test_router_analytics_compare_format_validation() {
    assert_route_name(
        build_args(|args| args.compare = Some("1:2".to_string())),
        "AnalyticsCommand",
    );
}

#[test]
fn test_router_analytics_changes_format_validation() {
    assert_route_name(
        build_args(|args| args.changes = Some("example.com:443:30".to_string())),
        "AnalyticsCommand",
    );
}

#[test]
fn test_router_analytics_trends_format_validation() {
    assert_route_name(
        build_args(|args| args.trends = Some("example.com:443:7".to_string())),
        "AnalyticsCommand",
    );
}

#[test]
fn test_router_analytics_dashboard_format_validation() {
    assert_route_name(
        build_args(|args| args.dashboard = Some("example.com:443:90".to_string())),
        "AnalyticsCommand",
    );
}

#[test]
fn test_router_analytics_multiple_operations() {
    let err = validate_err(build_args(|args| {
        args.compare = Some("1:2".to_string());
        args.trends = Some("example.com:443:30".to_string());
    }));
    assert!(err.contains("Cannot combine multiple analytics operations"));
}

#[test]
fn test_router_analytics_rejects_each_unsupported_export_format() {
    for configure in [
        |args: &mut Args| args.output.csv = Some(PathBuf::from("report.csv")),
        |args: &mut Args| args.output.html = Some(PathBuf::from("report.html")),
        |args: &mut Args| args.output.xml = Some(PathBuf::from("report.xml")),
        |args: &mut Args| args.output.sarif = Some(PathBuf::from("report.sarif")),
        |args: &mut Args| args.output.junit = Some(PathBuf::from("report.junit.xml")),
    ] {
        let error = validate_err(build_args(|args| {
            args.compare = Some("1:2".to_string());
            configure(args);
        }));
        assert!(error.contains("CSV/HTML/XML/SARIF/JUnit exports are not available"));
    }
}

// ============================================================================
// Edge Case Tests
// ============================================================================

#[test]
fn test_router_rejects_database_action_with_input_file() {
    let err = CommandRouter::route(build_args(|args| {
        args.database.init = true;
        args.input_file = Some(PathBuf::from("targets.txt"));
    }));
    assert!(err.is_err());
}

#[test]
fn test_router_rejects_database_action_with_mx() {
    let err = CommandRouter::route(build_args(|args| {
        args.database.init = true;
        args.mx_domain = Some("example.com".to_string());
    }));
    assert!(err.is_err());
}

#[test]
fn test_validate_all_analytics_options_together() {
    let err = validate_err(build_args(|args| {
        args.compare = Some("1:2".to_string());
        args.changes = Some("example.com:443:30".to_string());
        args.trends = Some("example.com:443:7".to_string());
        args.dashboard = Some("example.com:443:90".to_string());
    }));
    assert!(err.contains("Cannot combine multiple analytics operations"));
}

#[test]
fn test_router_with_port_override() {
    assert_route_name(
        build_args(|args| {
            args.target = Some("example.com".to_string());
            args.port = Some(8443);
        }),
        "ScanCommand",
    );
}

#[test]
fn test_router_with_ip_override() {
    assert_route_name(
        build_args(|args| {
            args.target = Some("example.com:443".to_string());
            args.ip = Some("192.168.1.1".to_string());
        }),
        "ScanCommand",
    );
}

#[test]
fn test_router_with_parallel_flag() {
    assert_route_name(
        build_args(|args| {
            args.input_file = Some(PathBuf::from("targets.txt"));
            args.network.parallel = true;
        }),
        "MassScanCommand",
    );
}

// ============================================================================
// Command Construction with Complex Args Tests
// ============================================================================

#[test]
fn test_scan_command_with_output_options() {
    let args = build_args(|args| {
        args.target = Some("example.com:443".to_string());
        args.output.json = Some(PathBuf::from("output.json"));
        args.output.json_pretty = true;
    });
    let cmd = ScanCommand::new(args);
    assert_eq!(cmd.name(), "ScanCommand");
}

#[test]
fn test_scan_command_with_compliance_options() {
    let args = build_args(|args| {
        args.target = Some("example.com:443".to_string());
        args.compliance.framework = Some("pci-dss".to_string());
        args.compliance.format = "json".to_string();
    });
    let cmd = ScanCommand::new(args);
    assert_eq!(cmd.name(), "ScanCommand");
}

#[test]
fn test_scan_command_with_database_storage() {
    let args = build_args(|args| {
        args.target = Some("example.com:443".to_string());
        args.database.store_results = true;
        args.database.config = Some(PathBuf::from("database.toml"));
    });
    let cmd = ScanCommand::new(args);
    assert_eq!(cmd.name(), "ScanCommand");
}

#[test]
fn test_mass_scan_command_with_filters() {
    let args = build_args(|args| {
        args.input_file = Some(PathBuf::from("targets.txt"));
        args.cert_filters.filter_expired = true;
        args.cert_filters.filter_self_signed = true;
    });
    let cmd = MassScanCommand::new(args);
    assert_eq!(cmd.name(), "MassScanCommand");
}

#[test]
fn test_monitor_command_with_config_file() {
    let args = build_args(|args| {
        args.monitoring.enable = true;
        args.monitoring.config = Some(PathBuf::from("monitor.toml"));
    });
    let cmd = MonitorCommand::new(args);
    assert_eq!(cmd.name(), "MonitorCommand");
}

#[test]
fn test_monitor_command_with_domain() {
    let args = build_args(|args| {
        args.monitoring.enable = true;
        args.monitoring.domain = Some("example.com:443".to_string());
    });
    let cmd = MonitorCommand::new(args);
    assert_eq!(cmd.name(), "MonitorCommand");
}

#[test]
fn test_api_server_command_with_custom_host_port() {
    let args = build_args(|args| {
        args.api_server.enable = true;
        args.api_server.host = Some("127.0.0.1".to_string());
        args.api_server.port = Some(8080);
    });
    let cmd = ApiServerCommand::new(args);
    assert_eq!(cmd.name(), "ApiServerCommand");
}

#[test]
fn test_ct_logs_command_with_custom_indices() {
    let args = build_args(|args| {
        args.ct_logs.enable = true;
        args.ct_logs.index = vec!["google=12345".to_string(), "cloudflare=67890".to_string()];
    });
    let cmd = CtLogsCommand::new(args);
    assert_eq!(cmd.name(), "CtLogsCommand");
}

#[test]
fn test_ct_logs_command_with_beginning_flag() {
    let args = build_args(|args| {
        args.ct_logs.enable = true;
        args.ct_logs.beginning = true;
    });
    let cmd = CtLogsCommand::new(args);
    assert_eq!(cmd.name(), "CtLogsCommand");
}

#[test]
fn test_database_command_with_multiple_operations() {
    let args = build_args(|args| {
        args.database.init = true;
        args.database.cleanup_days = Some(30);
        args.database.history = Some("example.com:443".to_string());
    });
    let cmd = DatabaseCommand::new(args);
    assert_eq!(cmd.name(), "DatabaseCommand");
}
