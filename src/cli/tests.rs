use super::*;

#[test]
fn test_ids_friendly_applies_conservative_throttle() {
    let mut args = Args::default();
    args.http.ids_friendly = true;
    let request = args.to_scan_request().expect("scan request should build");
    let expected = crate::utils::ids_friendly::IdsFriendlyConfig::default().min_delay_ms;
    assert_eq!(request.connection.sleep, Some(expected));
}

#[test]
fn test_compliance_framework_forces_full_scan_and_vulnerability_phase() {
    let mut args = Args::default();
    args.compliance.framework = Some("pci-dss-v4".to_string());
    let request = args.to_scan_request().expect("scan request should build");
    assert!(
        request.scan.scope.full,
        "a compliance scan must run a full scan so its rules see complete data"
    );
    assert!(
        request.should_run_vulnerability_phase(),
        "a compliance scan must run the vulnerability phase, otherwise a vulnerability-free requirement passes vacuously"
    );
}

#[test]
fn test_policy_forces_full_scan_and_vulnerability_phase() {
    let mut args = Args::default();
    args.compliance.policy = Some(std::path::PathBuf::from("policy.yaml"));
    let request = args.to_scan_request().expect("scan request should build");
    assert!(request.scan.scope.full);
    assert!(request.should_run_vulnerability_phase());
}

#[test]
fn test_fail_on_forces_vulnerability_phase_when_no_check_is_selected() {
    let mut args = Args {
        target: Some("example.com".to_string()),
        ..Default::default()
    };
    args.scan.all = true;
    args.output.fail_on = Some(crate::cli::FailOnSeverity::High);
    let request = args.to_scan_request().expect("scan request should build");
    assert!(
        request.should_run_vulnerability_phase(),
        "--fail-on gates on vulnerability findings, so the phase that produces them must run"
    );
    assert!(request.baseline_scan_requested());

    // A selected check already runs the vulnerability phase: keep the focus.
    args.scan.vulns.heartbleed = true;
    let request = args.to_scan_request().expect("scan request should build");
    assert!(!request.scan.scope.full);
    assert!(request.should_run_vulnerability_phase());

    // Without --fail-on the default scan stays as it was.
    args.scan.vulns.heartbleed = false;
    args.output.fail_on = None;
    let request = args.to_scan_request().expect("scan request should build");
    assert!(!request.should_run_vulnerability_phase());
}

#[test]
fn test_safe_profile_rejects_fail_on() {
    let args = Args {
        target: Some("example.com".to_string()),
        scan: ScanArgs {
            profile: Some(ScanProfile::Safe),
            ..Default::default()
        },
        output: OutputArgs {
            fail_on: Some(crate::cli::FailOnSeverity::High),
            ..Default::default()
        },
        ..Default::default()
    };
    let error = with_valid_compliance(args)
        .validate()
        .expect_err("--profile safe runs no vulnerability check, so --fail-on cannot be met");
    assert!(error.to_string().contains("--fail-on"));
}

#[test]
fn test_ip_override_is_rejected_with_multi_host_sources() {
    for configure in [
        (|args: &mut Args| args.cidr = Some("192.0.2.0/30".to_string())) as fn(&mut Args),
        |args| args.asn = Some("AS64496".to_string()),
        |args| args.mx_domain = Some("example.com".to_string()),
    ] {
        let mut args = with_valid_compliance(Args {
            ip: Some("192.0.2.10".to_string()),
            ..Default::default()
        });
        configure(&mut args);
        let error = args.validate().expect_err("--ip would pin every host");
        assert!(
            error.to_string().contains("--ip pins one address"),
            "{error}"
        );
    }
}

#[test]
fn test_json_multi_ip_is_rejected_where_it_is_never_written() {
    for configure in [
        (|args: &mut Args| args.input_file = Some("targets.txt".into())) as fn(&mut Args),
        |args| args.cidr = Some("192.0.2.0/30".to_string()),
        |args| args.asn = Some("AS64496".to_string()),
        |args| args.network.scan_all_ips = true,
    ] {
        let mut args = with_valid_compliance(Args {
            target: Some("example.com".to_string()),
            ..Default::default()
        });
        args.output.json_multi_ip = Some("multi.json".into());
        configure(&mut args);
        let error = args
            .validate()
            .expect_err("the multi-IP report is only written by single-target scans");
        assert!(
            error
                .to_string()
                .contains("--json-multi-ip is only supported"),
            "{error}"
        );
    }
}

#[test]
fn test_compliance_policy_and_store_are_rejected_for_mass_and_anycast_scans() {
    let sources = [
        (|args: &mut Args| args.input_file = Some("targets.txt".into())) as fn(&mut Args),
        |args| args.cidr = Some("192.0.2.0/30".to_string()),
        |args| args.asn = Some("AS64496".to_string()),
        |args| args.network.scan_all_ips = true,
    ];
    let requests = [
        (|args: &mut Args| args.compliance.framework = Some("pci-dss-v4".to_string()))
            as fn(&mut Args),
        |args| args.compliance.policy = Some("policy.yaml".into()),
        |args| {
            args.database.store_results = true;
            args.database.config = Some("database.toml".into());
        },
    ];
    for source in sources {
        for request in requests {
            let mut args = with_valid_compliance(Args {
                target: Some("example.com".to_string()),
                ..Default::default()
            });
            source(&mut args);
            request(&mut args);
            let error = args
                .validate()
                .expect_err("these modes never evaluate or store, so they must refuse");
            assert!(
                error
                    .to_string()
                    .contains("--compliance, --policy and --store are not supported"),
                "{error}"
            );
        }
    }
}

#[test]
fn test_certificate_filters_run_the_certificate_phase() {
    let mut args = Args {
        input_file: Some("targets.txt".into()),
        ..Default::default()
    };
    args.scan.protocols = true;
    args.cert_filters.filter_self_signed = true;
    let request = args.to_scan_request().expect("scan request should build");
    assert!(
        request.should_run_certificate_phase(),
        "a certificate filter needs certificate data to match anything"
    );
    assert!(request.should_run_protocol_phase());

    // The baseline already includes the certificate phase: keep it whole.
    let mut args = Args {
        input_file: Some("targets.txt".into()),
        ..Default::default()
    };
    args.scan.all = true;
    args.cert_filters.filter_expired = true;
    let request = args.to_scan_request().expect("scan request should build");
    assert!(!request.scan.certs.analyze_certificates);
    assert!(request.baseline_scan_requested());
}

#[test]
fn test_starttls_protocol_enables_protocol_phase() {
    let mut args = Args {
        target: Some("mail.example.com".to_string()),
        starttls: crate::cli::StarttlsArgs {
            protocol: Some("smtp".to_string()),
            ..Default::default()
        },
        ..Default::default()
    };
    args.scan.all = true;

    let request = args.to_scan_request().expect("scan request should build");

    assert!(request.should_run_protocol_phase());
    // STARTTLS selects the transport; it is not a protocol-only focus, so the
    // default baseline (ciphers, certificate, rating, ...) must still run.
    assert!(request.baseline_scan_requested());
    assert!(request.should_run_cipher_phase());
    assert!(request.should_run_certificate_phase());
    assert_eq!(
        request.starttls_protocol(),
        Some(crate::starttls::StarttlsProtocol::SMTP)
    );
    assert!(request.validate_for_scan().is_ok());

    // With the baseline disabled, STARTTLS alone still yields a protocol scan.
    args.scan.all = false;
    let request = args.to_scan_request().expect("scan request should build");
    assert!(!request.baseline_scan_requested());
    assert!(request.should_run_protocol_phase());
    assert!(request.validate_for_scan().is_ok());
}

#[test]
fn cli_scan_accessors_derive_values_from_the_validated_request() {
    let args = Args {
        target: Some("mail.example.test:587".to_string()),
        starttls: StarttlsArgs {
            protocol: Some("smtp".to_string()),
            ..Default::default()
        },
        ..Default::default()
    };

    assert_eq!(
        args.starttls_protocol().unwrap(),
        Some(crate::starttls::StarttlsProtocol::SMTP)
    );
    assert!(args.run_default_suite().is_ok());
    assert!(args.test_vulnerabilities().is_ok());
    assert!(args.protocols_to_test().is_ok());
    assert!(args.retry_config().is_ok());
}

#[test]
fn test_default_scan_without_compliance_does_not_force_full() {
    let args = Args::default();
    let request = args.to_scan_request().expect("scan request should build");
    assert!(
        !request.scan.scope.full,
        "a plain scan must not be forced to full by the compliance wiring"
    );
}

#[test]
fn test_explicit_sleep_overrides_ids_friendly_throttle() {
    let mut args = Args::default();
    args.http.ids_friendly = true;
    args.connection.sleep = Some(250);
    let request = args.to_scan_request().expect("scan request should build");
    assert_eq!(request.connection.sleep, Some(250));
}

#[test]
fn test_validate_rejects_conflicting_ip_options() {
    for (case, args) in [
        (
            "test-all-ips with first-ip-only",
            Args {
                network: NetworkArgs {
                    test_all_ips: true,
                    first_ip_only: true,
                    ..Default::default()
                },
                ..valid_untargeted_args()
            },
        ),
        (
            "explicit ip with test-all-ips",
            Args {
                ip: Some("127.0.0.1".to_string()),
                network: NetworkArgs {
                    test_all_ips: true,
                    ..Default::default()
                },
                ..valid_untargeted_args()
            },
        ),
        (
            "explicit ip with first-ip-only",
            Args {
                ip: Some("127.0.0.1".to_string()),
                network: NetworkArgs {
                    first_ip_only: true,
                    ..Default::default()
                },
                ..valid_untargeted_args()
            },
        ),
        (
            "scan-all-ips without target",
            Args {
                network: NetworkArgs {
                    scan_all_ips: true,
                    ..Default::default()
                },
                ..valid_untargeted_args()
            },
        ),
        (
            "scan-all-ips with test-all-ips",
            Args {
                target: Some("example.com:443".to_string()),
                network: NetworkArgs {
                    scan_all_ips: true,
                    test_all_ips: true,
                    ..Default::default()
                },
                ..valid_untargeted_args()
            },
        ),
    ] {
        assert!(args.validate().is_err(), "{case}");
    }
}

#[test]
fn test_validate_rejects_non_positive_history_limit() {
    let args = Args {
        database: DatabaseArgs {
            history: Some("example.com:443".to_string()),
            history_limit: 0,
            ..Default::default()
        },
        ..valid_untargeted_args()
    };
    assert!(args.validate().is_err());
}

#[test]
fn test_validate_rejects_negative_cleanup_days() {
    let args = Args {
        database: DatabaseArgs {
            cleanup_days: Some(-1),
            ..Default::default()
        },
        ..valid_untargeted_args()
    };
    assert!(args.validate().is_err());
}

#[test]
fn test_validate_xmpphost_requires_xmpp_starttls() {
    let args = Args {
        target: Some("example.com:5222".to_string()),
        starttls: StarttlsArgs {
            xmpphost: Some("chat.example.com".to_string()),
            ..Default::default()
        },
        ..valid_untargeted_args()
    };
    assert!(args.validate().is_err());
}

#[test]
fn test_validate_rejects_rooted_xmpphost() {
    let args = Args {
        target: Some("example.com:5222".to_string()),
        compliance: ComplianceArgs {
            format: "terminal".to_string(),
            policy_format: "terminal".to_string(),
            ..Default::default()
        },
        starttls: StarttlsArgs {
            xmpp: true,
            xmpphost: Some("chat.example.com.".to_string()),
            ..Default::default()
        },
        ..Default::default()
    };

    let err = args
        .validate()
        .expect_err("rooted XMPP hostname should fail validation");
    assert!(err.to_string().contains("trailing dot"));
}

#[test]
fn test_validate_invalid_mx_domain() {
    let args = Args {
        mx_domain: Some("example..com".to_string()),
        ..valid_untargeted_args()
    };
    assert!(args.validate().is_err());
}

#[test]
fn test_validate_parallel_options_require_mass_or_mx_mode() {
    for network in [
        NetworkArgs {
            parallel: true,
            ..Default::default()
        },
        NetworkArgs {
            max_parallel: DEFAULT_MAX_PARALLEL + 1,
            ..Default::default()
        },
    ] {
        let args = Args {
            target: Some("example.com:443".to_string()),
            network,
            ..valid_untargeted_args()
        };
        assert!(args.validate().is_err());
    }
}

#[test]
fn test_validate_rejects_zero_max_parallel() {
    let args = Args::parse_with_sources_from([
        "cipherrun",
        "--file",
        "targets.txt",
        "--parallel",
        "--max-parallel",
        "0",
    ])
    .expect("parse should succeed");
    let err = args
        .validate()
        .expect_err("zero max_parallel should be rejected");
    assert!(err.to_string().contains("--max-parallel"), "{err}");
}

#[test]
fn test_max_parallel_requires_parallel() {
    // Serial mode ignores the cap, so accepting it alone would silently scan
    // one target at a time.
    let err = Args::parse_with_sources_from([
        "cipherrun",
        "--file",
        "targets.txt",
        "--max-parallel",
        "5",
    ])
    .expect_err("--max-parallel without --parallel should be rejected");
    assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    assert!(err.to_string().contains("--parallel"), "{err}");
}

#[test]
fn test_validate_rejects_excessive_max_parallel() {
    let args = Args::parse_with_sources_from([
        "cipherrun",
        "--file",
        "targets.txt",
        "--parallel",
        "--max-parallel",
        "21",
    ])
    .expect("parse should succeed");
    let err = args
        .validate()
        .expect_err("excessive max_parallel should be rejected");
    assert!(err.to_string().contains("must not exceed 20"), "{err}");
}

#[test]
fn test_validate_scan_all_ips_rejects_non_json_artifacts() {
    let args = Args::parse_with_sources_from([
        "cipherrun",
        "--scan-all-ips",
        "--html",
        "anycast.html",
        "example.com:443",
    ])
    .expect("parse should succeed");
    let err = args
        .validate()
        .expect_err("Anycast should reject unsupported artifact formats");
    assert!(
        err.to_string().contains("supports JSON output only"),
        "{err}"
    );
}

#[test]
fn test_validate_mx_rejects_json_multi_ip() {
    let args = Args {
        mx_domain: Some("example.com".to_string()),
        output: OutputArgs {
            json_multi_ip: Some(std::path::PathBuf::from("multi-ip.json")),
            ..Default::default()
        },
        ..valid_untargeted_args()
    };
    assert!(args.validate().is_err());
}

#[test]
fn test_validate_json_multi_ip_needs_no_test_all_ips_but_rejects_single_address_modes() {
    let multi_ip = |test_all_ips: bool, first_ip_only: bool, ip: Option<&str>| {
        let mut args = valid_untargeted_args();
        args.target = Some("example.com:443".to_string());
        args.ip = ip.map(str::to_string);
        args.output.json_multi_ip = Some(std::path::PathBuf::from("multi-ip.json"));
        args.network.test_all_ips = test_all_ips;
        args.network.first_ip_only = first_ip_only;
        args.validate()
    };
    // All addresses are scanned by default, with or without --test-all-ips.
    assert!(multi_ip(false, false, None).is_ok());
    assert!(multi_ip(true, false, None).is_ok());

    let error = multi_ip(false, true, None).unwrap_err();
    assert!(error.to_string().contains("--first-ip-only"), "{error}");
    let error = multi_ip(false, false, Some("192.0.2.1")).unwrap_err();
    assert!(error.to_string().contains("--ip"), "{error}");
}

#[test]
fn test_validate_rejects_invalid_color_mode() {
    let args = Args::parse_with_sources_from(["cipherrun", "example.com:443", "--color", "4"])
        .expect("parse should succeed");

    assert!(args.validate().is_err());
}

#[test]
fn test_validate_accepts_supported_color_modes() {
    for color in 0..=3 {
        let args = Args::parse_with_sources_from([
            "cipherrun",
            "example.com:443",
            "--color",
            &color.to_string(),
        ])
        .expect("parse should succeed");

        assert!(
            args.validate().is_ok(),
            "color mode {color} should be valid"
        );
    }
}

#[test]
fn test_run_default_suite_flags() {
    let parsed = Args::parse_with_sources_from(["cipherrun"]).expect("parse should succeed");
    let args = parsed;
    assert!(
        args.run_default_suite()
            .expect("default suite should resolve")
    );

    let args = Args {
        scan: ScanArgs {
            protocols: true,
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(
        !args
            .run_default_suite()
            .expect("default suite should resolve")
    );
}

#[test]
fn test_vulnerability_flags() {
    let args = Args::default();
    assert!(
        !args
            .test_vulnerabilities()
            .expect("vulnerability setting should resolve")
    );

    let args = Args {
        scan: ScanArgs {
            vulns: crate::cli::VulnerabilityArgs {
                breach: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(
        args.test_vulnerabilities()
            .expect("vulnerability setting should resolve")
    );
}

#[test]
fn test_effective_sni() {
    let mut args = Args::default();
    assert_eq!(args.effective_sni("example.com"), "example.com");
    assert_eq!(args.effective_sni("example.com."), "example.com");

    args.tls.sni_name = Some("custom.test".to_string());
    assert_eq!(args.effective_sni("example.com."), "custom.test");
}

#[test]
fn test_protocols_to_test_flags() {
    let args = Args {
        scan: ScanArgs {
            ssl2: true,
            tls13: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let protocols = args
        .protocols_to_test()
        .expect("protocols should resolve")
        .unwrap();
    assert_eq!(
        protocols,
        vec![
            crate::protocols::Protocol::SSLv2,
            crate::protocols::Protocol::TLS13
        ]
    );

    let args = Args {
        scan: ScanArgs {
            tlsall: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let protocols = args
        .protocols_to_test()
        .expect("protocols should resolve")
        .unwrap();
    assert_eq!(
        protocols,
        vec![
            crate::protocols::Protocol::TLS10,
            crate::protocols::Protocol::TLS11,
            crate::protocols::Protocol::TLS12,
            crate::protocols::Protocol::TLS13,
        ]
    );

    let args = Args::default();
    assert!(
        args.protocols_to_test()
            .expect("protocols should resolve")
            .is_none()
    );
}

#[test]
fn test_retry_config() {
    let args = Args {
        connection: ConnectionArgs {
            no_retry: true,
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(
        args.retry_config()
            .expect("retry config should resolve")
            .is_none()
    );

    let args = Args {
        connection: ConnectionArgs {
            max_retries: 0,
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(
        args.retry_config()
            .expect("retry config should resolve")
            .is_none()
    );

    let args = Args {
        connection: ConnectionArgs {
            max_retries: 5,
            retry_backoff_ms: 250,
            max_backoff_ms: 2000,
            ..Default::default()
        },
        ..Default::default()
    };
    let cfg = args
        .retry_config()
        .expect("retry config should resolve")
        .expect("should return retry config");
    assert_eq!(cfg.max_retries, 5);
    assert_eq!(cfg.initial_backoff, std::time::Duration::from_millis(250));
    assert_eq!(cfg.max_backoff, std::time::Duration::from_millis(2000));
}

#[test]
fn test_run_default_suite_disabled_by_client_simulation() {
    let args = Args {
        fingerprint: FingerprintArgs {
            client_simulation: true,
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(
        !args
            .run_default_suite()
            .expect("default suite should resolve")
    );
}

#[test]
fn test_to_scan_request_preserves_functional_scan_flags() {
    let args = Args {
        scan: ScanArgs {
            vulns: crate::cli::VulnerabilityArgs {
                heartbleed: true,
                ..Default::default()
            },
            cipher_per_proto: true,
            server_defaults: true,
            disable_rating: true,
            fast: true,
            ocsp: true,
            show_certificates: true,
            pre_handshake: true,
            probe_status: true,
            ..Default::default()
        },
        ..Default::default()
    };

    let request = args.to_scan_request().expect("scan request should build");

    assert!(request.scan.ciphers.cipher_per_proto);
    assert!(request.scan.ciphers.server_defaults);
    assert!(request.scan.vulns.heartbleed);
    assert!(request.scan.prefs.disable_rating);
    assert!(request.scan.prefs.fast);
    assert!(request.scan.certs.ocsp);
    assert!(request.scan.certs.analyze_certificates);
    assert!(request.scan.prefs.pre_handshake);
    assert!(request.scan.prefs.probe_status);
}

#[test]
fn test_show_certificates_is_standalone_scan_workload() {
    let args = Args {
        target: Some("example.com".to_string()),
        scan: ScanArgs {
            all: false,
            show_certificates: true,
            ..Default::default()
        },
        ..Default::default()
    };

    let request = args.to_scan_request().expect("scan request should build");

    assert!(request.scan.certs.analyze_certificates);
    assert!(request.validate_for_scan().is_ok());
    assert!(request.should_run_certificate_phase());
}

#[test]
fn test_run_default_suite_respects_all_false() {
    let args = Args {
        target: Some("example.com".to_string()),
        scan: ScanArgs {
            all: false,
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(
        !args
            .run_default_suite()
            .expect("default suite should resolve")
    );
}

#[test]
fn test_parse_with_sources_tracks_explicit_fingerprint_flags() {
    let args = Args::parse_with_sources_from(["cipherrun", "--ja3=false", "--jarm=true"])
        .expect("parse should succeed");

    assert!(args.fingerprint_flag_sources.ja3_explicit);
    assert!(!args.fingerprint_flag_sources.ja3s_explicit);
    assert!(args.fingerprint_flag_sources.jarm_explicit);
}

#[test]
fn test_to_scan_request_preserves_explicit_fingerprint_sources() {
    let args = Args::parse_with_sources_from(["cipherrun", "--all=false", "--ja3=true"])
        .expect("parse should succeed");

    let request = args.to_scan_request().expect("scan request should build");

    assert!(request.fingerprint.explicit_ja3);
    assert!(!request.fingerprint.explicit_ja3s);
    assert!(!request.fingerprint.explicit_jarm);
    assert!(request.should_run_ja3_fingerprint());
    assert!(!request.should_run_ja3s_fingerprint());
    assert!(!request.should_run_jarm_fingerprint());
}

#[test]
fn raw_hello_flags_capture_the_hellos_they_include() {
    let request = |flag: &str| {
        Args::parse_with_sources_from(["cipherrun", "-p", flag, "--json", "r.json", "h.example"])
            .expect("parse should succeed")
            .to_scan_request()
            .expect("scan request should build")
    };

    let client = request("--client-hello");
    assert!(client.should_run_ja3_fingerprint());
    assert!(!client.should_run_ja3s_fingerprint());
    let server = request("--server-hello");
    assert!(server.should_run_ja3s_fingerprint());
    assert!(!server.should_run_ja3_fingerprint());
}

#[test]
fn test_explicit_positive_fingerprint_request_disables_default_suite() {
    let args =
        Args::parse_with_sources_from(["cipherrun", "--ja3=true"]).expect("parse should succeed");

    assert!(
        !args
            .run_default_suite()
            .expect("default suite should resolve")
    );
    assert!(
        args.to_scan_request()
            .expect("scan request should build")
            .should_run_ja3_fingerprint()
    );
}

#[test]
fn test_explicit_negative_fingerprint_flag_keeps_default_suite() {
    let args =
        Args::parse_with_sources_from(["cipherrun", "--ja3=false"]).expect("parse should succeed");

    assert!(
        args.run_default_suite()
            .expect("default suite should resolve")
    );
    assert!(
        !args
            .to_scan_request()
            .expect("scan request should build")
            .should_run_ja3_fingerprint()
    );
}

#[test]
fn test_probe_status_flag_disables_default_suite() {
    let args = Args::parse_with_sources_from(["cipherrun", "--probe-status"])
        .expect("parse should succeed");

    assert!(
        !args
            .run_default_suite()
            .expect("default suite should resolve")
    );
}

#[test]
fn test_pre_handshake_flag_disables_default_suite() {
    let args = Args::parse_with_sources_from(["cipherrun", "--pre-handshake"])
        .expect("parse should succeed");

    assert!(
        !args
            .run_default_suite()
            .expect("default suite should resolve")
    );
}

#[test]
fn test_ocsp_flag_disables_default_suite() {
    let args =
        Args::parse_with_sources_from(["cipherrun", "--ocsp"]).expect("parse should succeed");

    assert!(
        !args
            .run_default_suite()
            .expect("default suite should resolve")
    );
}

#[test]
fn test_client_simulation_flag_disables_default_suite() {
    let args = Args::parse_with_sources_from(["cipherrun", "--client-simulation"])
        .expect("parse should succeed");

    assert!(
        !args
            .run_default_suite()
            .expect("default suite should resolve")
    );
    assert!(
        args.to_scan_request()
            .expect("scan request should build")
            .should_run_client_simulation_phase()
    );
}

#[test]
fn test_validate_rejects_invalid_compliance_values() {
    for compliance in [
        ComplianceArgs {
            format: "jsno".to_string(),
            ..Default::default()
        },
        ComplianceArgs {
            policy_format: "cvs".to_string(),
            ..Default::default()
        },
        ComplianceArgs {
            severity: Some("info".to_string()),
            ..Default::default()
        },
    ] {
        let args = Args {
            compliance,
            ..Default::default()
        };

        assert!(args.validate().is_err());
    }
}

#[test]
fn test_to_scan_request_preserves_proxy_and_resolvers() {
    let args = Args {
        network: NetworkArgs {
            proxy: Some("proxy.example.com:8080".to_string()),
            resolvers: vec!["8.8.8.8".to_string(), "1.1.1.1".to_string()],
            ..Default::default()
        },
        ..Default::default()
    };

    let request = args.to_scan_request().expect("scan request should build");

    assert_eq!(
        request.network.proxy.as_deref(),
        Some("proxy.example.com:8080")
    );
    assert_eq!(
        request.network.resolvers,
        vec!["8.8.8.8".to_string(), "1.1.1.1".to_string()]
    );
}

#[test]
fn test_validate_rejects_invalid_proxy() {
    let args = Args {
        network: NetworkArgs {
            proxy: Some("proxy.example.com:notaport".to_string()),
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(args.validate().is_err());
}

#[test]
fn test_to_scan_request_rejects_invalid_allowed_cidr() {
    let args = Args {
        network: NetworkArgs {
            allow_cidrs: vec!["10.20.0.0/not-a-prefix".to_string()],
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(
        args.to_scan_request()
            .unwrap_err()
            .to_string()
            .contains("Invalid --allow-cidr")
    );
}

#[test]
fn test_scan_profiles_map_to_distinct_phase_sets() {
    let parse = |profile| {
        Args::parse_with_sources_from(["cipherrun", "--profile", profile, "example.com"])
            .unwrap()
            .to_scan_request()
            .unwrap()
    };

    let safe = parse("safe");
    assert!(safe.should_run_protocol_phase());
    assert!(safe.should_run_certificate_phase());
    assert!(safe.should_run_http_headers_phase());
    assert!(!safe.should_run_cipher_phase());
    assert!(!safe.should_run_vulnerability_phase());

    let standard = parse("standard");
    assert!(standard.baseline_scan_requested());
    assert!(standard.should_run_cipher_phase());
    assert!(!standard.should_run_vulnerability_phase());

    let aggressive = parse("aggressive");
    assert!(aggressive.baseline_scan_requested());
    assert!(aggressive.should_run_vulnerability_phase());
}

#[test]
fn test_safe_profile_rejects_active_vulnerability_probe() {
    let args = Args::parse_with_sources_from([
        "cipherrun",
        "--profile",
        "safe",
        "--heartbleed",
        "example.com",
    ])
    .unwrap();

    assert!(
        args.validate()
            .unwrap_err()
            .to_string()
            .contains("cannot be combined with vulnerability probes")
    );
}

#[test]
fn safe_profile_rejects_each_incompatible_probe_and_compliance_mode() {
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
            vulns: crate::cli::VulnerabilityArgs {
                heartbleed: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: crate::cli::VulnerabilityArgs {
                ccs: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: crate::cli::VulnerabilityArgs {
                ticketbleed: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: crate::cli::VulnerabilityArgs {
                robot: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: crate::cli::VulnerabilityArgs {
                renegotiation: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: crate::cli::VulnerabilityArgs {
                crime: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: crate::cli::VulnerabilityArgs {
                breach: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: crate::cli::VulnerabilityArgs {
                poodle: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: crate::cli::VulnerabilityArgs {
                fallback: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: crate::cli::VulnerabilityArgs {
                sweet32: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: crate::cli::VulnerabilityArgs {
                beast: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: crate::cli::VulnerabilityArgs {
                lucky13: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: crate::cli::VulnerabilityArgs {
                freak: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: crate::cli::VulnerabilityArgs {
                logjam: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: crate::cli::VulnerabilityArgs {
                drown: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: crate::cli::VulnerabilityArgs {
                early_data: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ScanArgs {
            vulns: crate::cli::VulnerabilityArgs {
                grease: true,
                ..Default::default()
            },
            ..Default::default()
        },
    ];

    for (index, scan) in incompatible_scans.into_iter().enumerate() {
        let args = Args {
            scan: ScanArgs {
                profile: Some(ScanProfile::Safe),
                ..scan
            },
            ..Default::default()
        };
        assert!(
            with_valid_compliance(args).validate().is_err(),
            "incompatible probe {index}"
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
        let args = Args {
            scan: ScanArgs {
                profile: Some(ScanProfile::Safe),
                ..Default::default()
            },
            compliance,
            ..Default::default()
        };
        assert!(with_valid_compliance(args).validate().is_err());
    }

    let safe = Args {
        target: Some("example.com".to_string()),
        scan: ScanArgs {
            profile: Some(ScanProfile::Safe),
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(with_valid_compliance(safe).validate().is_ok());
}

fn with_valid_compliance(mut args: Args) -> Args {
    args.compliance.format = "terminal".to_string();
    args.compliance.policy_format = "terminal".to_string();
    args
}

#[test]
fn scan_all_ips_rejects_every_single_report_format_and_conflicting_target_mode() {
    let unsupported_outputs = [
        OutputArgs {
            csv: Some("report.csv".into()),
            ..Default::default()
        },
        OutputArgs {
            html: Some("report.html".into()),
            ..Default::default()
        },
        OutputArgs {
            xml: Some("report.xml".into()),
            ..Default::default()
        },
        OutputArgs {
            sarif: Some("report.sarif".into()),
            ..Default::default()
        },
        OutputArgs {
            junit: Some("report.xml".into()),
            ..Default::default()
        },
        OutputArgs {
            output_all: Some("reports".into()),
            ..Default::default()
        },
    ];
    for output in unsupported_outputs {
        let args = Args {
            target: Some("example.com".to_string()),
            network: NetworkArgs {
                scan_all_ips: true,
                ..Default::default()
            },
            output,
            ..Default::default()
        };
        assert!(with_valid_compliance(args).validate().is_err());
    }

    let invalid_targets = [
        Args {
            network: NetworkArgs {
                scan_all_ips: true,
                ..Default::default()
            },
            ..Default::default()
        },
        Args {
            input_file: Some("targets.txt".into()),
            target: Some("example.com".to_string()),
            network: NetworkArgs {
                scan_all_ips: true,
                ..Default::default()
            },
            ..Default::default()
        },
        Args {
            mx_domain: Some("example.com".to_string()),
            network: NetworkArgs {
                scan_all_ips: true,
                ..Default::default()
            },
            ..Default::default()
        },
    ];
    for args in invalid_targets {
        assert!(with_valid_compliance(args).validate().is_err());
    }

    for (ip, network) in [
        (
            Some("192.0.2.1".to_string()),
            NetworkArgs {
                scan_all_ips: true,
                ..Default::default()
            },
        ),
        (
            None,
            NetworkArgs {
                scan_all_ips: true,
                first_ip_only: true,
                ..Default::default()
            },
        ),
    ] {
        let args = Args {
            target: Some("example.com".to_string()),
            ip,
            network,
            ..Default::default()
        };
        assert!(with_valid_compliance(args).validate().is_err());
    }
}

#[test]
fn validate_rejects_remaining_incompatible_scan_options() {
    for args in [
        Args {
            target: Some("example.com".to_string()),
            output: OutputArgs {
                baseline: Some("baseline.json".into()),
                ..Default::default()
            },
            input_file: Some("targets.txt".into()),
            ..Default::default()
        },
        Args {
            target: Some("example.com".to_string()),
            output: OutputArgs {
                baseline: Some("baseline.json".into()),
                ..Default::default()
            },
            asn: Some("64512".to_string()),
            ..Default::default()
        },
        Args {
            target: Some("example.com".to_string()),
            output: OutputArgs {
                baseline: Some("baseline.json".into()),
                ..Default::default()
            },
            cidr: Some("192.0.2.0/24".into()),
            ..Default::default()
        },
        Args {
            target: Some("example.com".to_string()),
            output: OutputArgs {
                baseline: Some("baseline.json".into()),
                ..Default::default()
            },
            network: NetworkArgs {
                scan_all_ips: true,
                ..Default::default()
            },
            ..Default::default()
        },
        Args {
            connection: ConnectionArgs {
                delay: Some("not-a-duration".to_string()),
                ..Default::default()
            },
            ..Default::default()
        },
        Args {
            fingerprint: FingerprintArgs {
                export_hello: Some("invalid".to_string()),
                ..Default::default()
            },
            ..Default::default()
        },
        Args {
            api_server: ApiServerArgs {
                enable: true,
                ..Default::default()
            },
            network: NetworkArgs {
                allow_private: true,
                ..Default::default()
            },
            ..Default::default()
        },
        Args {
            output: OutputArgs {
                warnings: Some("verbose".to_string()),
                ..Default::default()
            },
            ..Default::default()
        },
        Args {
            output: OutputArgs {
                color: 4,
                no_color: true,
                ..Default::default()
            },
            ..Default::default()
        },
        Args {
            input_file: Some("targets.txt".into()),
            output: OutputArgs {
                sarif: Some("report.sarif".into()),
                ..Default::default()
            },
            ..Default::default()
        },
        Args {
            input_file: Some("targets.txt".into()),
            output: OutputArgs {
                junit: Some("report.xml".into()),
                ..Default::default()
            },
            ..Default::default()
        },
    ] {
        assert!(args.validate().is_err());
    }

    for args in [
        Args {
            output: OutputArgs {
                warnings: Some(" DEFAULT ".to_string()),
                ..Default::default()
            },
            ..Default::default()
        },
        Args {
            output: OutputArgs {
                color: 4,
                no_colour: true,
                ..Default::default()
            },
            ..Default::default()
        },
    ] {
        assert!(with_valid_compliance(args).validate().is_ok());
    }
}

#[test]
fn test_validate_rejects_append_and_overwrite() {
    let args = Args {
        output: OutputArgs {
            append: true,
            overwrite: true,
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(args.validate().is_err());
}

#[test]
fn test_validate_rejects_mass_scan_single_report_exports() {
    for output in [
        OutputArgs {
            csv: Some(std::path::PathBuf::from("report.csv")),
            ..Default::default()
        },
        OutputArgs {
            html: Some(std::path::PathBuf::from("report.html")),
            ..Default::default()
        },
        OutputArgs {
            xml: Some(std::path::PathBuf::from("report.xml")),
            ..Default::default()
        },
    ] {
        let args = Args {
            input_file: Some(std::path::PathBuf::from("targets.txt")),
            output,
            ..valid_untargeted_args()
        };

        assert!(args.validate().is_err());
    }
}

/// Parsed defaults pass `validate()`, so each case below fails on its own
/// rule rather than on the (invalid) empty compliance formats of
/// `Args::default()`.
fn parsed_single_target_args() -> Args {
    let args = Args::parse_with_sources_from(["cipherrun", "example.com:443"])
        .expect("parse should succeed");
    args.validate()
        .expect("parsed single-target defaults should be valid");
    args
}

#[test]
fn validate_reports_each_rule_against_an_otherwise_valid_request() {
    type Mutation = Box<dyn Fn(&mut Args)>;
    let cases: Vec<(&str, Mutation)> = vec![
        (
            "--baseline is only supported for a single-target or --mx scan",
            Box::new(|args| {
                args.output.baseline = Some("baseline.json".into());
                args.network.scan_all_ips = true;
            }),
        ),
        (
            "--discover-hosts is only supported for a single-target scan",
            Box::new(|args| {
                args.scan.discover_hosts = true;
                args.network.scan_all_ips = true;
            }),
        ),
        (
            "--history-limit must be positive",
            Box::new(|args| {
                args.database.history = Some("example.com:443".to_string());
                args.database.history_limit = 0;
            }),
        ),
        (
            "--cleanup-days cannot be negative",
            Box::new(|args| args.database.cleanup_days = Some(-1)),
        ),
        (
            "Cannot combine --append with --overwrite",
            Box::new(|args| {
                args.output.append = true;
                args.output.overwrite = true;
            }),
        ),
        (
            "--append is only supported for CSV exports",
            Box::new(|args| {
                args.output.append = true;
                args.output.json = Some("scan.json".into());
            }),
        ),
        (
            "--append is only supported for CSV exports",
            Box::new(|args| {
                args.output.append = true;
                args.output.output_all = Some("scan".into());
            }),
        ),
        (
            "Mass scan only supports JSON collection export",
            Box::new(|args| {
                args.target = None;
                args.input_file = Some("targets.txt".into());
                args.output.junit = Some("report.xml".into());
            }),
        ),
    ];

    for (expected, mutate) in cases {
        let mut args = parsed_single_target_args();
        mutate(&mut args);
        let error = args.validate().expect_err(expected);
        assert!(error.to_string().contains(expected), "{expected}: {error}");
    }
}

#[test]
fn validate_rejects_malformed_mx_and_xmpp_hostnames_on_a_valid_request() {
    let mut args = parsed_single_target_args();
    args.target = None;
    args.mx_domain = Some("example..com".to_string());
    assert!(matches!(args.validate(), Err(crate::TlsError::Other(_))));

    let mut args = parsed_single_target_args();
    args.starttls.xmpphost = Some("chat..example.com".to_string());
    assert!(matches!(args.validate(), Err(crate::TlsError::Other(_))));
}

/// Valid parsed defaults without a target, so struct-literal cases fail on
/// the rule they name rather than on `Args::default()`'s empty formats.
fn valid_untargeted_args() -> Args {
    let mut args = parsed_single_target_args();
    args.target = None;
    args
}

#[test]
fn quiet_silences_scan_progress_without_changing_machine_modes() {
    use crate::application::OutputPresentationMode;

    let mut args = parsed_single_target_args();
    assert_eq!(
        args.to_scan_request().unwrap().presentation_mode,
        OutputPresentationMode::Normal
    );
    args.output.quiet = true;
    assert_eq!(
        args.to_scan_request().unwrap().presentation_mode,
        OutputPresentationMode::Quiet
    );
    // Presenters keep rendering normal results; only the scanner goes quiet.
    assert_eq!(
        args.output_presentation_mode(),
        OutputPresentationMode::Normal
    );

    args.cert_filters.dns_only = true;
    assert_eq!(
        args.to_scan_request().unwrap().presentation_mode,
        OutputPresentationMode::DnsOnly
    );
}

#[test]
fn discover_hosts_flags_map_to_the_scan_request() {
    let args = Args::parse_with_sources_from([
        "cipherrun",
        "--discover-hosts",
        "--discover-limit",
        "7",
        "example.com",
    ])
    .expect("parse should succeed");
    args.validate().expect("single-target discovery is valid");
    let request = args.to_scan_request().unwrap();
    assert!(request.scan.scope.discover_hosts);
    assert_eq!(request.scan.scope.discover_limit, 7);

    let default_limit =
        Args::parse_with_sources_from(["cipherrun", "--discover-hosts", "example.com"])
            .unwrap()
            .to_scan_request()
            .unwrap();
    assert_eq!(default_limit.scan.scope.discover_limit, 0);

    assert!(
        Args::parse_with_sources_from(["cipherrun", "--discover-limit", "5", "example.com"])
            .is_err()
    );
    assert!(
        Args::parse_with_sources_from([
            "cipherrun",
            "--discover-hosts",
            "--discover-limit",
            "0",
            "example.com"
        ])
        .is_err()
    );
}

#[test]
fn normalize_idn_hostnames_converts_flag_values_to_ascii() {
    let mut args = Args {
        mx_domain: Some("münchen.de".to_string()),
        ..Args::default()
    };
    args.tls.sni_name = Some("bücher.de".to_string());
    args.starttls.xmpphost = Some("例え.jp".to_string());
    args.normalize_idn_hostnames().expect("valid IDNs convert");
    assert_eq!(args.mx_domain.as_deref(), Some("xn--mnchen-3ya.de"));
    assert_eq!(args.tls.sni_name.as_deref(), Some("xn--bcher-kva.de"));
    assert_eq!(args.starttls.xmpphost.as_deref(), Some("xn--r8jz45g.jp"));

    let mut ascii = Args::default();
    ascii.tls.sni_name = Some("Example.COM".to_string());
    ascii
        .normalize_idn_hostnames()
        .expect("ASCII names pass through");
    assert_eq!(ascii.tls.sni_name.as_deref(), Some("Example.COM"));

    let mut invalid = Args::default();
    invalid.tls.sni_name = Some("bü cher.de".to_string());
    let error = invalid.normalize_idn_hostnames().unwrap_err();
    assert!(matches!(error, crate::TlsError::InvalidInput { .. }));
    assert!(
        error
            .to_string()
            .contains("not a valid internationalized domain name")
    );
}

#[test]
fn monitor_mode_rejects_flags_it_would_ignore() {
    let parse = |argv: &[&str]| {
        let mut full = vec!["cipherrun"];
        full.extend_from_slice(argv);
        Args::parse_with_sources_from(full).expect("arguments should parse")
    };

    // The monitor honours its own flags, logging/colour, and the network
    // flags its certificate fetches use.
    parse(&[
        "--monitor",
        "--monitor-domain",
        "example.com:443",
        "-6",
        "--resolvers",
        "1.1.1.1",
        "--allow-private",
        "--allow-cidr",
        "10.0.0.0/8",
        "--add-ca",
        "internal-root.pem",
        "--phone-out",
        "-vv",
        "--no-color",
    ])
    .validate()
    .expect("flags the monitor honours are accepted");
    parse(&["--test-alert", "--monitor-config", "monitor.toml"])
        .validate()
        .expect("--test-alert takes the monitor configuration");
    // The CT-fed monitor checks the names it discovers like --monitor does.
    parse(&[
        "--ct-logs",
        "--ct-monitor-config",
        "monitor.toml",
        "-4",
        "--resolvers",
        "1.1.1.1",
        "--allow-private",
        "--allow-cidr",
        "10.0.0.0/8",
        "--add-ca",
        "internal-root.pem",
        "--phone-out",
    ])
    .validate()
    .expect("flags the CT-fed monitor's checks honour are accepted");

    for (argv, expected) in [
        (
            &["--monitor", "--proxy", "http://127.0.0.1:8080"][..],
            "--proxy is not supported with --monitor",
        ),
        (
            &["--monitor", "--connect-timeout", "3"][..],
            "--connect-timeout is not supported with --monitor",
        ),
        (
            &["--monitor", "--sni-name", "example.org"][..],
            "--sni-name is not supported with --monitor",
        ),
        (
            &["--monitor", "-t", "smtp"][..],
            "--starttls is not supported with --monitor",
        ),
        (
            &["--monitor", "example.com"][..],
            "<target> is not supported with --monitor",
        ),
        (
            &["--test-alert", "-6"][..],
            "-6 is not supported with --test-alert",
        ),
        (
            &["--test-alert", "--add-ca", "root.pem"][..],
            "--add-ca is not supported with --test-alert",
        ),
        (
            &["--test-alert", "--phone-out"][..],
            "--phone-out is not supported with --test-alert",
        ),
    ] {
        let error = parse(argv)
            .validate()
            .expect_err("a flag the monitor ignores must be rejected");
        assert!(error.to_string().contains(expected), "{argv:?}: {error}");
    }

    // Outside the monitor nothing changes.
    parse(&["example.com", "--proxy", "http://127.0.0.1:8080"])
        .validate()
        .expect("a scan still takes --proxy");
}

#[test]
fn mode_flag_allowlists_name_real_arguments() {
    let command = Args::command();
    let ids = super::mode_args::ALL_MODE_ARG_LISTS
        .iter()
        .flat_map(|list| list.iter().copied())
        .chain(super::mode_args::dependent_arg_ids());
    for id in ids {
        assert!(
            command.get_arguments().any(|arg| arg.get_id() == id),
            "{id} is not an argument id"
        );
    }
}

#[test]
fn non_scan_modes_reject_flags_they_would_ignore() {
    let parse = |argv: &[&str]| {
        let mut full = vec!["cipherrun"];
        full.extend_from_slice(argv);
        Args::parse_with_sources_from(full).expect("arguments should parse")
    };

    for argv in [
        &[
            "-4",
            "--resolvers",
            "1.1.1.1",
            "--allow-private",
            "--allow-cidr",
            "10.0.0.0/8",
            "--proxy",
            "socks5://127.0.0.1:1080",
            "--connect-timeout",
            "3",
            "--socket-timeout",
            "4",
            "-v",
            "pqc",
            "--ssh-host",
            "10.0.0.5",
        ][..],
        &["--no-color", "pqc", "--ssh", "sshd_config"],
        &["-vv", "diff", "old.json", "new.json", "--json"],
        &["schema"],
        &["remediate", "scan.json", "--format", "nginx"],
        &[
            "--serve",
            "--api-config",
            "api.toml",
            "--api-host",
            "0.0.0.0",
            "--api-port",
            "9000",
            "--api-max-concurrent",
            "4",
            "--api-swagger",
            "--db-config",
            "db.toml",
        ],
        &[
            "--worker",
            "--api-config",
            "api.toml",
            "--db-config",
            "db.toml",
        ],
        &[
            "--ct-logs",
            "--ct-index",
            "google_argon=5",
            "--ct-poll-interval",
            "10",
            "--ct-batch-size",
            "50",
            "--ct-json",
            "--ct-silent",
        ],
        &[
            "--compare",
            "1:2",
            "--db-config",
            "db.toml",
            "--json",
            "out.json",
            "--json-pretty",
            "--outprefix",
            "x",
            "--overwrite",
            "-q",
        ],
        &[
            "--history",
            "example.com:443",
            "--history-limit",
            "5",
            "--db-config",
            "db.toml",
        ],
        &["--db-init", "--db-config", "db.toml"],
        &["--cleanup-days", "30", "--db-config", "db.toml"],
    ] {
        parse(argv)
            .validate()
            .unwrap_or_else(|error| panic!("{argv:?} must be accepted: {error}"));
    }

    for (argv, expected) in [
        (
            &["--resolvers", "1.1.1.1", "pqc", "--ssh", "sshd_config"][..],
            "--resolvers is not supported with pqc;",
        ),
        (
            &[
                "--sni-name",
                "example.org",
                "pqc",
                "--ssh-host",
                "example.org",
            ][..],
            "--sni-name is not supported with pqc --ssh-host",
        ),
        (
            &["--port", "2222", "pqc", "--ssh-host", "example.org"][..],
            "--port is not supported with pqc --ssh-host",
        ),
        (
            &["-6", "diff", "old.json", "new.json"][..],
            "-6 is not supported with diff",
        ),
        (
            &["--proxy", "http://127.0.0.1:8080", "schema"][..],
            "--proxy is not supported with schema",
        ),
        (
            &[
                "--allow-private",
                "remediate",
                "scan.json",
                "--format",
                "nginx",
            ][..],
            "--allow-private is not supported with remediate",
        ),
        (
            &[
                "--serve",
                "--api-config",
                "a.toml",
                "--proxy",
                "http://p:8080",
            ][..],
            "--proxy is not supported with --serve",
        ),
        (
            &[
                "--serve",
                "--api-config",
                "a.toml",
                "--compliance",
                "pci-dss-v4",
            ][..],
            "--compliance is not supported with --serve",
        ),
        (
            &[
                "--worker",
                "--api-config",
                "a.toml",
                "--db-config",
                "d.toml",
                "--api-port",
                "1",
            ][..],
            "--api-port is not supported with --worker",
        ),
        (
            &["--ct-logs", "--resolvers", "1.1.1.1"][..],
            "--resolvers is not supported with --ct-logs (it applies to the checks of the CT-fed monitor, so it needs --ct-monitor-config);",
        ),
        (
            &["--ct-logs", "--proxy", "127.0.0.1:3128"][..],
            "--proxy is not supported with --ct-logs;",
        ),
        (
            &[
                "--ct-logs",
                "--ct-monitor-config",
                "monitor.toml",
                "--proxy",
                "127.0.0.1:3128",
            ][..],
            "--proxy is not supported with --ct-logs --ct-monitor-config;",
        ),
        (
            &[
                "--compare",
                "1:2",
                "--db-config",
                "d.toml",
                "--fail-on",
                "high",
            ][..],
            "--fail-on is not supported with analytics",
        ),
        (
            &[
                "--history",
                "example.com:443",
                "--db-config",
                "d.toml",
                "--store",
            ][..],
            "--store is not supported with --db-init/--cleanup-days/--history",
        ),
    ] {
        let error = parse(argv)
            .validate()
            .expect_err("a flag the mode ignores must be rejected");
        let message = error.to_string();
        assert!(message.contains(expected), "{argv:?}: {message}");
        assert!(
            message.contains("accepts only these global flags: "),
            "{message}"
        );
    }

    // A scan keeps every flag; a database action with a scan source is left
    // to the router, which rejects the combination itself.
    parse(&[
        "example.com",
        "--resolvers",
        "1.1.1.1",
        "--sni-name",
        "a.example",
    ])
    .validate()
    .expect("a scan takes every scan flag");
    parse(&[
        "example.com",
        "--history",
        "example.com:443",
        "--sni-name",
        "a",
    ])
    .validate()
    .expect("database action with a scan source is the router's to reject");
}

#[test]
fn flags_of_an_inactive_mode_are_rejected() {
    let parse = |argv: &[&str]| {
        let mut full = vec!["cipherrun"];
        full.extend_from_slice(argv);
        Args::parse_with_sources_from(full).expect("arguments should parse")
    };

    for (argv, expected) in [
        (
            &["example.com", "--history-limit", "5"][..],
            "--history-limit is used only with --history;",
        ),
        (
            &["--db-init", "--db-config", "d.toml", "--history-limit", "5"][..],
            "--history-limit is used only with --history;",
        ),
        (
            &["example.com", "--db-config", "d.toml"][..],
            "--db-config is used only with --store or --history or --db-init",
        ),
        (
            &["example.com", "--api-port", "9000"][..],
            "--api-port is used only with --serve;",
        ),
        (
            &["example.com", "--api-config", "a.toml"][..],
            "--api-config is used only with --serve or --worker;",
        ),
        (
            &["example.com", "--monitor-domain", "a.example:443"][..],
            "--monitor-domain is used only with --monitor;",
        ),
        (
            &["example.com", "--monitor-config", "m.toml"][..],
            "--monitor-config is used only with --monitor or --test-alert;",
        ),
        (
            &["example.com", "--ct-poll-interval", "5"][..],
            "--ct-poll-interval is used only with --ct-logs;",
        ),
        (
            &["example.com", "--compliance-format", "json"][..],
            "--compliance-format is used only with --compliance;",
        ),
        (
            &["example.com", "--severity", "high"][..],
            "--severity is used only with --compliance;",
        ),
        (
            &["example.com", "--enforce"][..],
            "--enforce is used only with --policy;",
        ),
        (
            &["--mx", "example.com", "--policy-format", "json"][..],
            "--policy-format is used only with --policy;",
        ),
        (
            &["example.com", "--client-hello"][..],
            "--client-hello is used only with --json or --json-multi-ip or --output-all;",
        ),
        (
            &["example.com", "--server-hello", "--csv", "r.csv"][..],
            "--server-hello is used only with --json or --json-multi-ip or --output-all;",
        ),
    ] {
        let error = parse(argv)
            .validate()
            .expect_err("a flag of an inactive mode must be rejected");
        assert!(error.to_string().contains(expected), "{argv:?}: {error}");
    }

    for argv in [
        &[
            "example.com",
            "--store",
            "--db-config",
            "d.toml",
            "--compliance",
            "pci-dss-v4",
            "--compliance-format",
            "json",
            "--severity",
            "high",
            "--policy",
            "p.yaml",
            "--policy-format",
            "json",
            "--enforce",
        ][..],
        &[
            "--monitor",
            "--monitor-config",
            "m.toml",
            "--monitor-domain",
            "a.example:443",
        ],
        &["--test-alert", "--monitor-config", "m.toml"],
        &[
            "--ct-logs",
            "--ct-poll-interval",
            "5",
            "--ct-batch-size",
            "10",
        ],
    ] {
        parse(argv)
            .validate()
            .unwrap_or_else(|error| panic!("{argv:?} must be accepted: {error}"));
    }
}

#[test]
fn listing_and_example_flags_reject_a_scan_they_would_skip() {
    let parse = |argv: &[&str]| {
        let mut full = vec!["cipherrun"];
        full.extend_from_slice(argv);
        Args::parse_with_sources_from(full).expect("arguments should parse")
    };

    for argv in [
        &["--show-ciphers", "--no-color"][..],
        &["--list-compliance"],
        &["--api-config-example", "api.toml"],
        &["--db-config-example", "db.toml", "-v"],
        &["--local", "--openssl", "/usr/bin/openssl"],
    ] {
        parse(argv)
            .validate()
            .unwrap_or_else(|error| panic!("{argv:?} must be accepted: {error}"));
    }

    for (argv, expected) in [
        (
            &["--show-ciphers", "example.com"][..],
            "<target> is not supported with --show-ciphers",
        ),
        (
            &[
                "--list-compliance",
                "--compliance",
                "pci-dss-v4",
                "example.com",
            ][..],
            "<target> is not supported with --list-compliance",
        ),
        (
            &["--api-config-example", "a.toml", "--serve"][..],
            "--api-config-example is not supported with --serve",
        ),
        (
            &["--db-config-example", "d.toml", "-p", "example.com"][..],
            "<target> is not supported with --db-config-example",
        ),
        (
            &["--local", "--ssl-native"][..],
            "--ssl-native is not supported with --local",
        ),
    ] {
        let error = parse(argv)
            .validate()
            .expect_err("a flag the listing mode skips must be rejected");
        assert!(error.to_string().contains(expected), "{argv:?}: {error}");
    }
}

#[test]
fn retry_flags_are_rejected_with_no_retry() {
    let parse = |argv: &[&str]| {
        let mut full = vec!["cipherrun", "example.com"];
        full.extend_from_slice(argv);
        Args::parse_with_sources_from(full).expect("arguments should parse")
    };
    for (argv, expected) in [
        (&["--no-retry", "--max-retries", "5"][..], "--max-retries"),
        (
            &["--retry-backoff", "200", "--no-retry"][..],
            "--retry-backoff",
        ),
        (&["--no-retry", "--max-backoff", "900"][..], "--max-backoff"),
    ] {
        let error = parse(argv)
            .validate()
            .expect_err("a retry flag --no-retry switches off must be rejected");
        assert!(
            error
                .to_string()
                .contains(&format!("{expected} has no effect with --no-retry")),
            "{argv:?}: {error}"
        );
    }
    parse(&["--no-retry"]).validate().expect("--no-retry alone");
    parse(&[
        "--max-retries",
        "5",
        "--retry-backoff",
        "200",
        "--max-backoff",
        "900",
    ])
    .validate()
    .expect("retry tuning without --no-retry");
}

#[test]
fn dns_only_output_runs_the_certificate_phase() {
    let request = Args::parse_with_sources_from(["cipherrun", "-p", "--dns", "h.example"])
        .expect("parse should succeed")
        .to_scan_request()
        .expect("scan request should build");

    assert!(request.should_run_certificate_phase());
}

#[test]
fn cipher_suite_flags_are_refused_when_cipher_enumeration_is_off() {
    let parse = |argv: &[&str]| {
        let mut full = vec!["cipherrun"];
        full.extend_from_slice(argv);
        Args::parse_with_sources_from(full).expect("arguments should parse")
    };
    for (argv, expected) in [
        // -p kept a workload, so -e used to be dropped without a word.
        (
            &["-p", "-e", "--no-ciphersuites", "example.com"][..],
            "--each-cipher tests cipher suites, but --no-ciphersuites turns cipher suite enumeration off; drop one of them",
        ),
        // Alone it used to end in "at least one effective scan phase".
        (
            &["-e", "--no-ciphersuites", "example.com"][..],
            "--each-cipher tests cipher suites, but --no-ciphersuites",
        ),
        (
            &["--server-preference", "--no-ciphersuites", "example.com"][..],
            "--server-preference tests cipher suites, but --no-ciphersuites",
        ),
        (
            &["--profile", "safe", "-E", "example.com"][..],
            "--cipher-per-proto tests cipher suites, but --profile safe turns cipher suite enumeration off",
        ),
    ] {
        let error = parse(argv)
            .validate()
            .expect_err("a cipher suite flag without cipher enumeration must be rejected");
        assert!(error.to_string().contains(expected), "{argv:?}: {error}");
    }
    for argv in [
        &["-p", "--no-ciphersuites", "example.com"][..],
        &["--profile", "safe", "example.com"],
        &["-e", "example.com"],
    ] {
        parse(argv)
            .validate()
            .expect("no cipher suite flag conflicts with the enumeration setting");
    }
}

#[test]
fn fingerprint_databases_are_refused_when_the_fingerprint_is_not_computed() {
    let parse = |argv: &[&str]| {
        let mut full = vec!["cipherrun"];
        full.extend_from_slice(argv);
        Args::parse_with_sources_from(full).expect("arguments should parse")
    };
    // A missing file: the refusal must come before any attempt to load it.
    let missing = std::env::temp_dir().join(format!(
        "cipherrun-missing-fingerprint-db-{}.json",
        std::process::id()
    ));
    let missing = missing.to_str().expect("temp path should be UTF-8");
    for (argv, expected) in [
        (
            &["--ja3=false", "--ja3-db", missing, "example.com"][..],
            "--ja3-db is used only when the scan computes the JA3 fingerprint, which this one does not (--ja3=false, or a focused scan without --ja3=true)",
        ),
        (
            &["-p", "--ja3s-db", missing, "example.com"][..],
            "--ja3s-db is used only when the scan computes the JA3S fingerprint",
        ),
        (
            &["--jarm=false", "--jarm-db", missing, "example.com"][..],
            "--jarm-db is used only when the scan computes the JARM fingerprint",
        ),
    ] {
        let error = parse(argv)
            .validate()
            .expect_err("an unused fingerprint database must be rejected");
        assert!(error.to_string().contains(expected), "{argv:?}: {error}");
    }
    // When the fingerprint is computed the database is still loaded.
    for argv in [
        &["--ja3-db", missing, "example.com"][..],
        &["-p", "--jarm=true", "--jarm-db", missing, "example.com"],
    ] {
        let error = parse(argv)
            .validate()
            .expect_err("a missing database the scan uses must be rejected");
        assert!(error.to_string().contains("database"), "{argv:?}: {error}");
        assert!(
            !error.to_string().contains("is used only when"),
            "{argv:?}: {error}"
        );
    }
}

#[test]
fn http_checks_are_refused_for_mail_and_starttls_targets() {
    let parse = |argv: &[&str]| {
        let mut full = vec!["cipherrun"];
        full.extend_from_slice(argv);
        Args::parse_with_sources_from(full).expect("arguments should parse")
    };
    for argv in [
        &["--mx", "example.com", "--headers"][..],
        &["-t", "smtp", "mail.example.com:587", "--hsts-preload"][..],
        &["--rdp", "rdp.example.com", "--assume-http"][..],
    ] {
        let error = parse(argv)
            .validate()
            .expect_err("an HTTPS check on a non-HTTP service must be rejected");
        assert!(
            error
                .to_string()
                .contains("an HTTPS request to the scanned port"),
            "{argv:?}: {error}"
        );
    }
    // MX hosts get no header check, so a User-Agent would be unused.
    let error = parse(&["--mx", "example.com", "--user-agent", "x"])
        .validate()
        .expect_err("--user-agent without any HTTP request must be rejected");
    assert!(
        error.to_string().contains("--user-agent has no effect"),
        "{error}"
    );
    parse(&["--mx", "example.com", "-B", "--user-agent", "x"])
        .validate()
        .expect("BREACH requests carry the User-Agent");
}

#[test]
fn certificate_filters_are_refused_outside_mass_scans() {
    let parse = |argv: &[&str]| {
        let mut full = vec!["cipherrun"];
        full.extend_from_slice(argv);
        Args::parse_with_sources_from(full).expect("arguments should parse")
    };
    for (argv, expected) in [
        (
            &["example.com", "-x"][..],
            "--expired filters mass-scan results",
        ),
        (
            &["--mx", "example.com", "--self-signed"][..],
            "--self-signed filters mass-scan results",
        ),
        (
            &["example.com", "--scan-all-ips", "-u"][..],
            "--untrusted filters mass-scan results",
        ),
    ] {
        let error = parse(argv)
            .validate()
            .expect_err("a certificate filter outside a mass scan must be rejected");
        assert!(error.to_string().contains(expected), "{argv:?}: {error}");
    }
    for argv in [
        &["-f", "targets.txt", "-x", "-m", "-r"][..],
        &["--cidr", "192.0.2.0/30", "--self-signed"][..],
        &["--asn", "AS64500", "-u"][..],
    ] {
        parse(argv)
            .validate()
            .expect("mass scans apply the certificate filters");
    }
}

#[test]
fn summary_scan_modes_reject_result_detail_flags() {
    let parse = |argv: &[&str]| {
        let mut full = vec!["cipherrun"];
        full.extend_from_slice(argv);
        Args::parse_with_sources_from(full).expect("arguments should parse")
    };
    for (argv, expected) in [
        (
            &["--mx", "example.com", "--export-hello", "hex"][..],
            "--export-hello is not supported with --mx:",
        ),
        (
            &["-f", "targets.txt", "--wide"][..],
            "--wide is not supported with --file/--asn/--cidr:",
        ),
        (
            &["--cidr", "192.0.2.0/30", "--show-certificates"][..],
            "--show-certificates is not supported with --file/--asn/--cidr:",
        ),
        (
            &["example.com", "--scan-all-ips", "--hints"][..],
            "--hints is not supported with --scan-all-ips:",
        ),
        (
            &["--mx", "example.com", "--warnings", "off"][..],
            "--warnings is not supported with --mx:",
        ),
        (
            &["-f", "targets.txt", "--dns"][..],
            "--dns is not supported with --file/--asn/--cidr:",
        ),
        (
            &["--mx", "example.com", "--response-only"][..],
            "--response-only is not supported with --mx:",
        ),
    ] {
        let error = parse(argv)
            .validate()
            .expect_err("a result-detail flag a summary mode ignores must be rejected");
        assert!(error.to_string().contains(expected), "{argv:?}: {error}");
    }
    for argv in [
        &[
            "example.com",
            "--wide",
            "--hints",
            "--show-times",
            "--iana-names",
            "--show-cipher-ids",
            "--colorblind",
            "--show-certificates",
            "--warnings",
            "batch",
            "--export-hello",
            "hex",
        ][..],
        &["--mx", "example.com", "-q", "--json", "mx.json"],
    ] {
        parse(argv)
            .validate()
            .unwrap_or_else(|error| panic!("{argv:?} must be accepted: {error}"));
    }
}

#[test]
fn generated_sni_flags_are_rejected_where_they_cannot_apply() {
    let parse = |argv: &[&str]| {
        let mut full = vec!["cipherrun"];
        full.extend_from_slice(argv);
        Args::parse_with_sources_from(full).expect("arguments should parse")
    };
    for (argv, expected) in [
        (
            &["example.com", "--random-sni"][..],
            "--random-sni applies only to targets given as an IP address",
        ),
        (
            &["https://example.com:8443/", "--reverse-ptr-sni"][..],
            "--reverse-ptr-sni applies only to targets given as an IP address",
        ),
        (
            &["--mx", "example.com", "--random-sni"][..],
            "--random-sni applies only to targets given as an IP address",
        ),
        (
            &["192.0.2.1", "--sni-name", "a.example", "--random-sni"][..],
            "--random-sni has no effect with --sni-name",
        ),
        (
            &["192.0.2.1", "--reverse-ptr-sni", "--sni-name", "a.example"][..],
            "--reverse-ptr-sni has no effect with --sni-name",
        ),
    ] {
        let error = parse(argv)
            .validate()
            .expect_err("a generated-SNI flag that cannot apply must be rejected");
        assert!(error.to_string().contains(expected), "{argv:?}: {error}");
    }
    for argv in [
        &["192.0.2.1", "--random-sni", "--reverse-ptr-sni"][..],
        &["[2001:db8::1]:443", "--random-sni"],
        &["-f", "targets.txt", "--random-sni"],
        &["--cidr", "192.0.2.0/30", "--reverse-ptr-sni"],
        &["example.com", "--sni-name", "a.example"],
    ] {
        parse(argv)
            .validate()
            .unwrap_or_else(|error| panic!("{argv:?} must be accepted: {error}"));
    }
}

#[test]
fn output_file_modifiers_need_an_output_file() {
    let parse = |argv: &[&str]| {
        let mut full = vec!["cipherrun", "example.com"];
        full.extend_from_slice(argv);
        Args::parse_with_sources_from(full).expect("arguments should parse")
    };
    for (argv, expected) in [
        (&["--append"][..], "--append is used only with --csv;"),
        (
            &["--outprefix", "x-"][..],
            "--outprefix is used only with --json or",
        ),
        (
            &["--overwrite", "--export-hello", "hex", "--outprefix", "x-"][..],
            "--outprefix is used only with --json or",
        ),
        (
            &["--overwrite"][..],
            "--overwrite is used only with --json or",
        ),
    ] {
        let error = parse(argv)
            .validate()
            .expect_err("an output modifier without an output file must be rejected");
        assert!(error.to_string().contains(expected), "{argv:?}: {error}");
    }
    for argv in [
        &["--csv", "out.csv", "--append"][..],
        &["--json", "out.json", "--outprefix", "x-", "--overwrite"],
        &["-o", "bundle", "--outprefix", "x-"],
        &["--export-hello", "hex", "--overwrite"],
    ] {
        parse(argv)
            .validate()
            .unwrap_or_else(|error| panic!("{argv:?} must be accepted: {error}"));
    }
}

#[test]
fn http_request_flags_need_a_check_that_sends_http() {
    let parse = |argv: &[&str]| {
        let mut full = vec!["cipherrun", "example.com"];
        full.extend_from_slice(argv);
        Args::parse_with_sources_from(full).expect("arguments should parse")
    };
    for (argv, expected) in [
        (
            &["-p", "--user-agent", "probe/1"][..],
            "--user-agent has no effect: this scan sends no HTTP request",
        ),
        (
            &["-e", "--basicauth", "u:p"][..],
            "--basicauth has no effect: this scan sends no HTTP request",
        ),
        (
            &["-p", "--reqheader", "X-A: b"][..],
            "--reqheader has no effect: this scan sends no HTTP request",
        ),
        (&["-B", "--sneaky"][..], "--sneaky has no effect"),
        (
            &["--headers", "--sneaky", "--user-agent", "probe/1"][..],
            "--sneaky has no effect with --user-agent",
        ),
    ] {
        let error = parse(argv)
            .validate()
            .expect_err("an HTTP flag the scan never uses must be rejected");
        assert!(error.to_string().contains(expected), "{argv:?}: {error}");
    }
    for argv in [
        &[
            "--user-agent",
            "probe/1",
            "--basicauth",
            "u:p",
            "--reqheader",
            "X-A: b",
        ][..],
        &["--headers", "--sneaky"],
        &["-B", "--user-agent", "probe/1"],
        &["-p", "--hsts-preload", "--reqheader", "X-A: b"],
    ] {
        parse(argv)
            .validate()
            .unwrap_or_else(|error| panic!("{argv:?} must be accepted: {error}"));
    }
}

#[test]
fn max_concurrent_vuln_tests_needs_a_vulnerability_test() {
    let parse = |argv: &[&str]| {
        let mut full = vec![
            "cipherrun",
            "example.com",
            "--max-concurrent-vuln-tests",
            "2",
        ];
        full.extend_from_slice(argv);
        Args::parse_with_sources_from(full).expect("arguments should parse")
    };
    for argv in [&[][..], &["-p"], &["-e", "--headers"]] {
        let error = parse(argv)
            .validate()
            .expect_err("a vulnerability test limit without vulnerability tests must be rejected");
        assert!(
            error.to_string().contains(
                "--max-concurrent-vuln-tests has no effect: this scan runs no vulnerability test"
            ),
            "{argv:?}: {error}"
        );
    }
    for argv in [
        &["-U"][..],
        &["--full"],
        &["-H"],
        &["--fail-on", "high"],
        &["-p", "-B"],
    ] {
        parse(argv)
            .validate()
            .unwrap_or_else(|error| panic!("{argv:?} must be accepted: {error}"));
    }
}

#[test]
fn starttls_only_rejects_scan_flags_it_would_ignore() {
    let parse = |argv: &[&str]| {
        let mut full = vec!["cipherrun", "--starttls-only"];
        full.extend_from_slice(argv);
        Args::parse_with_sources_from(full).expect("arguments should parse")
    };

    for argv in [
        &[
            "-t",
            "xmpp",
            "--xmpphost",
            "chat.example.org",
            "mail.example.org",
            "--port",
            "5222",
            "--ip",
            "192.0.2.1",
            "--allow-private",
            "--allow-cidr",
            "10.0.0.0/8",
            "--proxy",
            "socks5://127.0.0.1:1080",
            "--connect-timeout",
            "3",
            "--socket-timeout",
            "4",
            "--json",
            "out.json",
            "--json-pretty",
            "--overwrite",
            "-v",
        ][..],
        &[
            "--starttls-smtp",
            "--first-ip-only",
            "-4",
            "--resolvers",
            "1.1.1.1",
            "mail.example.org:587",
        ],
        &["--xmpp-server", "--no-color", "example.org"],
        &["--rdp", "example.org"],
    ] {
        parse(argv)
            .validate()
            .unwrap_or_else(|error| panic!("{argv:?} must be accepted: {error}"));
    }

    for (argv, expected) in [
        (
            &["-t", "smtp", "--html", "out.html", "mail.example.org"][..],
            "--html is not supported with --starttls-only",
        ),
        (
            &["-t", "smtp", "--mx", "example.org"][..],
            "--mx is not supported with --starttls-only",
        ),
        (
            &["-t", "smtp", "-f", "targets.txt"][..],
            "--file is not supported with --starttls-only",
        ),
        (
            &["-t", "smtp", "-U", "mail.example.org"][..],
            "is not supported with --starttls-only",
        ),
        (
            &["-t", "smtp", "--sni-name", "a.example", "mail.example.org"][..],
            "--sni-name is not supported with --starttls-only",
        ),
        (
            &["-t", "smtp", "--test-all-ips", "mail.example.org"][..],
            "--test-all-ips is not supported with --starttls-only",
        ),
        (
            &["-t", "smtp", "--serve"][..],
            "--serve is not supported with --starttls-only",
        ),
    ] {
        let error = parse(argv)
            .validate()
            .expect_err("an ignored flag must be rejected")
            .to_string();
        assert!(error.contains(expected), "{argv:?}: {error}");
        assert!(error.contains("--starttls-only accepts only"), "{error}");
    }
}

#[test]
fn systemd_monitor_unit_exec_start_parses_as_monitor_mode() {
    let unit = include_str!("../../examples/cipherrun-monitor.service");
    let exec_start = unit
        .split("ExecStart=")
        .nth(1)
        .expect("unit should have ExecStart")
        .split("\n\n")
        .next()
        .expect("ExecStart block");
    let argv: Vec<&str> = exec_start
        .split_whitespace()
        .filter(|token| *token != "\\")
        .collect();

    let args = Args::parse_with_sources_from(argv).expect("ExecStart should parse");

    assert!(args.monitoring.enable);
    assert_eq!(
        args.monitoring.config.as_deref(),
        Some(std::path::Path::new("/etc/cipherrun/monitor.toml"))
    );
    assert_eq!(
        args.monitoring.domains_file.as_deref(),
        Some(std::path::Path::new("/etc/cipherrun/domains.txt"))
    );
    assert!(args.target.is_none());
}
