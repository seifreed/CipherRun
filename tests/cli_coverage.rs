use cipherrun::cli::{
    Args, CertificateFilterArgs, ComplianceArgs, ConnectionArgs, FingerprintArgs, NetworkArgs,
    OutputArgs, ScanArgs, ScanProfile,
};

fn assert_rejected(args: Args, message: &str) {
    let mut args = args;
    args.compliance.format = "terminal".to_string();
    args.compliance.policy_format = "terminal".to_string();
    let error = args
        .validate()
        .expect_err("invalid CLI options must be rejected");
    assert!(error.to_string().contains(message), "{error}");
}

#[test]
fn safe_profile_rejects_each_incompatible_scan_option() {
    let incompatible_scans = [
        ScanArgs {
            full: true,
            ..Default::default()
        },
        ScanArgs {
            vulnerabilities: true,
            ..Default::default()
        },
        ScanArgs {
            vulns: cipherrun::cli::VulnerabilityArgs {
                heartbleed: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: cipherrun::cli::VulnerabilityArgs {
                ccs: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: cipherrun::cli::VulnerabilityArgs {
                ticketbleed: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: cipherrun::cli::VulnerabilityArgs {
                robot: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: cipherrun::cli::VulnerabilityArgs {
                renegotiation: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: cipherrun::cli::VulnerabilityArgs {
                crime: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: cipherrun::cli::VulnerabilityArgs {
                breach: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: cipherrun::cli::VulnerabilityArgs {
                poodle: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: cipherrun::cli::VulnerabilityArgs {
                fallback: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: cipherrun::cli::VulnerabilityArgs {
                sweet32: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: cipherrun::cli::VulnerabilityArgs {
                beast: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: cipherrun::cli::VulnerabilityArgs {
                lucky13: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: cipherrun::cli::VulnerabilityArgs {
                freak: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: cipherrun::cli::VulnerabilityArgs {
                logjam: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: cipherrun::cli::VulnerabilityArgs {
                drown: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: cipherrun::cli::VulnerabilityArgs {
                early_data: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: cipherrun::cli::VulnerabilityArgs {
                grease: true,
                ..Default::default()
            },
            ..Default::default()
        },
    ];

    for scan in incompatible_scans {
        assert_rejected(
            Args {
                scan: ScanArgs {
                    profile: Some(ScanProfile::Safe),
                    ..scan
                },
                ..Default::default()
            },
            "cannot be combined with vulnerability probes",
        );
    }

    for compliance in [
        ComplianceArgs {
            framework: Some("pci-dss-v4".to_string()),
            ..Default::default()
        },
        ComplianceArgs {
            policy: Some("policy.yaml".into()),
            ..Default::default()
        },
    ] {
        assert_rejected(
            Args {
                scan: ScanArgs {
                    profile: Some(ScanProfile::Safe),
                    ..Default::default()
                },
                compliance,
                ..Default::default()
            },
            "cannot be combined with vulnerability probes",
        );
    }
}

#[test]
fn validation_rejects_remaining_incompatible_cli_options() {
    assert_rejected(
        Args {
            mx_domain: Some("mail.example.com".into()),
            output: OutputArgs {
                json_multi_ip: Some("multi.json".into()),
                ..Default::default()
            },
            ..Default::default()
        },
        "not --mx",
    );
    assert_rejected(
        Args {
            output: OutputArgs {
                json_multi_ip: Some("multi.json".into()),
                ..Default::default()
            },
            network: NetworkArgs {
                first_ip_only: true,
                ..Default::default()
            },
            ..Default::default()
        },
        "drop --first-ip-only / --ip",
    );

    for max_parallel in [0, cipherrun::cli::DEFAULT_MAX_PARALLEL + 1] {
        assert_rejected(
            Args {
                network: NetworkArgs {
                    max_parallel,
                    ..Default::default()
                },
                ..Default::default()
            },
            if max_parallel == 0 {
                "must be greater than 0"
            } else {
                "must not exceed"
            },
        );
    }

    let anycast = |network, output, target, ip, input_file, mx_domain| Args {
        target,
        ip,
        input_file,
        mx_domain,
        network: NetworkArgs {
            scan_all_ips: true,
            ..network
        },
        output,
        ..Default::default()
    };
    assert_rejected(
        anycast(
            NetworkArgs::default(),
            OutputArgs {
                html: Some("report.html".into()),
                ..Default::default()
            },
            Some("example.com".into()),
            None,
            None,
            None,
        ),
        "supports JSON output only",
    );
    assert_rejected(
        anycast(
            NetworkArgs::default(),
            OutputArgs::default(),
            None,
            None,
            None,
            None,
        ),
        "requires a single target scan",
    );
    assert_rejected(
        anycast(
            NetworkArgs::default(),
            OutputArgs::default(),
            Some("example.com".into()),
            Some("192.0.2.1".into()),
            None,
            None,
        ),
        "with --ip",
    );
    assert_rejected(
        anycast(
            NetworkArgs {
                test_all_ips: true,
                ..Default::default()
            },
            OutputArgs::default(),
            Some("example.com".into()),
            None,
            None,
            None,
        ),
        "with --test-all-ips",
    );

    assert_rejected(
        Args {
            target: Some("example.com".into()),
            network: NetworkArgs {
                parallel: true,
                ..Default::default()
            },
            ..Default::default()
        },
        "only supported with --file",
    );
    assert_rejected(
        Args {
            connection: ConnectionArgs {
                delay: Some("invalid".into()),
                ..Default::default()
            },
            ..Default::default()
        },
        "Invalid --delay value",
    );
    assert_rejected(
        Args {
            fingerprint: FingerprintArgs {
                export_hello: Some("invalid".into()),
                ..Default::default()
            },
            ..Default::default()
        },
        "Unknown --export-hello format",
    );
    assert_rejected(
        Args {
            network: NetworkArgs {
                proxy: Some("proxy.example.com:not-a-port".into()),
                ..Default::default()
            },
            ..Default::default()
        },
        "Invalid port number",
    );
    assert_rejected(
        Args {
            network: NetworkArgs {
                resolvers: vec!["not-an-ip".into()],
                ..Default::default()
            },
            ..Default::default()
        },
        "Invalid resolver address",
    );
    assert_rejected(
        Args {
            output: OutputArgs {
                warnings: Some("invalid".into()),
                ..Default::default()
            },
            ..Default::default()
        },
        "Invalid warning mode",
    );
    assert_rejected(
        Args {
            output: OutputArgs {
                color: 4,
                ..Default::default()
            },
            ..Default::default()
        },
        "Invalid color mode",
    );
}

#[test]
fn public_cli_accessors_preserve_scan_and_certificate_settings() {
    let args = Args {
        target: Some("example.com".into()),
        http: cipherrun::cli::HttpArgs {
            ids_friendly: true,
            ..Default::default()
        },
        cert_filters: CertificateFilterArgs {
            filter_expired: true,
            filter_self_signed: true,
            filter_mismatched: true,
            filter_revoked: true,
            filter_untrusted: true,
            ..Default::default()
        },
        ..Default::default()
    };

    let request = args
        .to_scan_request()
        .expect("valid scan options should map");
    assert!(request.connection.sleep.is_some());
    assert!(!args.run_default_suite().unwrap());
    assert!(!args.test_vulnerabilities().unwrap());
    assert!(args.protocols_to_test().unwrap().is_none());
    assert!(args.retry_config().unwrap().is_some());
    assert_eq!(args.effective_sni("www.Example.COM."), "www.Example.COM");
    assert!(args.has_certificate_filters());
    let filters = args.to_certificate_filters();
    assert!(filters.expired && filters.self_signed && filters.mismatched);
    assert!(filters.revoked && filters.untrusted);
    let _presentation = args.output_presentation_mode();

    let mut invalid_cidr = Args::default();
    invalid_cidr.network.allow_cidrs.push("not-a-cidr".into());
    assert!(invalid_cidr.to_scan_request().is_err());
}
