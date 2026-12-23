use super::*;
use crate::protocols::Protocol;
use crate::starttls::StarttlsProtocol;
#[cfg(unix)]
use std::ffi::OsString;
#[cfg(unix)]
use std::os::unix::ffi::OsStringExt;

type ConfigureScanRequest = fn(&mut ScanRequest);

fn assert_common_error_contains(request: ScanRequest, expected: &str) {
    let err = request
        .validate_common()
        .expect_err("request should fail validation");
    assert!(err.to_string().contains(expected));
}

#[test]
fn rejects_conflicting_scan_configuration_with_specific_diagnostics() {
    let cases: [(ConfigureScanRequest, &str); 14] = [
        (
            |request| {
                request.network.test_all_ips = true;
                request.network.first_ip_only = true;
            },
            "--test-all-ips and --first-ip-only",
        ),
        (
            |request| {
                request.ip = Some("8.8.8.8".to_string());
                request.network.first_ip_only = true;
            },
            "--ip with --first-ip-only",
        ),
        (
            |request| request.network.proxy = Some("http://proxy.example.com/path".into()),
            "Invalid proxy configuration",
        ),
        (
            |request| request.network.resolvers = vec!["not-an-ip".to_string()],
            "Invalid custom resolver list",
        ),
        (
            |request| request.connection.connect_timeout = Some(0),
            "Connect timeout must be greater than 0",
        ),
        (
            |request| request.tls.openssl_timeout = Some(0),
            "OpenSSL timeout must be greater than 0",
        ),
        (
            |request| {
                request.tls.ech = true;
                request.tls.client_key = Some("client.key".into());
                request.tls.client_certs = Some("client.crt".into());
            },
            "Cannot combine --ech with client certificate authentication",
        ),
        (
            |request| request.starttls.protocol = Some("unknown".to_string()),
            "Unsupported STARTTLS protocol",
        ),
        (
            |request| {
                request.scan.vulns.heartbleed = true;
                request.scan.vulns.no_heartbleed = true;
            },
            "Cannot combine Heartbleed testing",
        ),
        (
            |request| {
                request.scan.vulns.fallback = true;
                request.scan.vulns.no_fallback = true;
            },
            "Cannot combine TLS fallback testing",
        ),
        (
            |request| {
                request.scan.vulns.renegotiation = true;
                request.scan.vulns.no_renegotiation = true;
            },
            "Cannot combine renegotiation testing",
        ),
        (
            |request| {
                request.scan.vulns.crime = true;
                request.scan.vulns.no_compression = true;
            },
            "Cannot combine CRIME testing",
        ),
        (
            |request| request.tls.openssl_path = Some("/usr/bin/openssl".into()),
            "only used with --ssl-native or --local",
        ),
        (
            |request| request.connection.retry_backoff_ms = request.connection.max_backoff_ms + 1,
            "Retry backoff cannot be greater than max backoff",
        ),
    ];

    for (configure, expected) in cases {
        let mut request = ScanRequest::default();
        configure(&mut request);
        assert_common_error_contains(request, expected);
    }
}

#[test]
fn maps_full_scan_options_into_internal_request() {
    let request = ScanRequest {
        target: Some("example.com:443".to_string()),
        scan: ScanRequestScan {
            proto: ScanRequestProto {
                enabled: true,
                ..Default::default()
            },
            ciphers: ScanRequestCiphers {
                each_cipher: true,
                ..Default::default()
            },
            vulns: ScanRequestVulns {
                vulnerabilities: true,
                ..Default::default()
            },
            prefs: ScanRequestPrefs {
                headers: true,
                ..Default::default()
            },
            scope: ScanRequestScope {
                all: true,
                full: true,
                ..Default::default()
            },
            ..Default::default()
        },
        fingerprint: ScanRequestFingerprint {
            client_simulation: true,
            ..Default::default()
        },
        ..Default::default()
    };

    assert_eq!(request.target.as_deref(), Some("example.com:443"));
    assert!(request.scan.proto.enabled);
    assert!(request.scan.ciphers.each_cipher);
    assert!(request.scan.vulns.vulnerabilities);
    assert!(request.scan.prefs.headers);
    assert!(request.scan.scope.all);
    assert!(request.fingerprint.client_simulation);
}

#[test]
fn builds_protocol_filter_from_flags() {
    let request = ScanRequest {
        scan: ScanRequestScan {
            proto: ScanRequestProto {
                ssl2: true,
                tls13: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert_eq!(
        request.protocols_to_test(),
        Some(vec![Protocol::SSLv2, Protocol::TLS13])
    );
}

#[test]
fn builds_quic_protocol_filter_from_explicit_flag() {
    let request = ScanRequest {
        scan: ScanRequestScan {
            proto: ScanRequestProto {
                quic: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert_eq!(request.protocols_to_test(), Some(vec![Protocol::QUIC]));
}

#[test]
fn starttls_protocol_supports_telnet() {
    let request = ScanRequest {
        target: Some("mail.example.com".to_string()),
        starttls: ScanRequestStarttls {
            protocol: Some("telnet".to_string()),
            ..Default::default()
        },
        ..Default::default()
    };

    assert_eq!(request.starttls_protocol(), Some(StarttlsProtocol::Telnet));
    assert!(request.should_run_protocol_phase());
    assert!(request.has_starttls_negotiation_request());
    assert!(request.validate_common().is_ok());
    assert!(request.validate_for_scan().is_ok());
}

#[test]
fn validate_common_accepts_valid_sni_ech_and_xmpp_host() {
    let request = ScanRequest {
        tls: ScanRequestTls {
            sni_name: Some("tls.example.com".to_string()),
            ech: true,
            ..Default::default()
        },
        starttls: ScanRequestStarttls {
            protocol: Some("xmpp-server".to_string()),
            xmpphost: Some("chat.example.com".to_string()),
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(request.validate_common().is_ok());
}

#[test]
fn rejects_rdp_with_string_starttls_protocol() {
    let request = ScanRequest {
        starttls: ScanRequestStarttls {
            protocol: Some("telnet".to_string()),
            rdp: true,
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(request.validate_common().is_err());
}

#[test]
fn effective_sni_normalizes_rooted_default_hostname() {
    let mut request = ScanRequest::default();
    assert_eq!(request.effective_sni("example.com."), "example.com");

    request.tls.sni_name = Some("custom.test".to_string());
    assert_eq!(request.effective_sni("example.com."), "custom.test");
}

#[test]
fn rejects_conflicting_ip_scan_modes() {
    let request = ScanRequest {
        ip: Some("127.0.0.1".to_string()),
        network: ScanRequestNetwork {
            test_all_ips: true,
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(request.validate_common().is_err());
}

#[test]
fn rejects_ip_override_conflicting_with_address_family() {
    let ipv4_with_ipv6_only = ScanRequest {
        ip: Some("8.8.8.8".to_string()),
        network: ScanRequestNetwork {
            ipv6_only: true,
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(ipv4_with_ipv6_only.validate_common().is_err());

    let ipv6_with_ipv4_only = ScanRequest {
        ip: Some("2001:4860:4860::8888".to_string()),
        network: ScanRequestNetwork {
            ipv4_only: true,
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(ipv6_with_ipv4_only.validate_common().is_err());
}

#[test]
fn rejects_private_ip_override() {
    let request = ScanRequest {
        ip: Some("127.0.0.1".to_string()),
        ..Default::default()
    };

    assert_common_error_contains(request, "Invalid IP override");
}

#[test]
fn allows_private_ip_override_only_with_matching_network_policy() {
    let request = ScanRequest {
        ip: Some("10.20.1.5".to_string()),
        network: ScanRequestNetwork {
            allow_cidrs: vec!["10.20.0.0/16".parse().unwrap()],
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(request.validate_common().is_ok());
}

#[test]
fn rejects_malformed_ip_override() {
    let request = ScanRequest {
        ip: Some("not-an-ip".to_string()),
        ..Default::default()
    };

    assert_common_error_contains(request, "Invalid IP override");
}

#[test]
fn rejects_missing_target_for_scan() {
    let request = ScanRequest::default();
    assert!(request.validate_for_scan().is_err());
}

#[test]
fn rejects_target_without_effective_scan_workload() {
    let request = ScanRequest {
        target: Some("example.com:443".to_string()),
        ..Default::default()
    };

    assert!(request.validate_for_scan().is_err());
}

#[test]
fn allows_probe_status_only_scan_requests() {
    let request = ScanRequest {
        target: Some("example.com:443".to_string()),
        scan: ScanRequestScan {
            prefs: ScanRequestPrefs {
                probe_status: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(request.validate_for_scan().is_ok());
}

#[test]
fn rejects_hardfail_without_phone_out() {
    let request = ScanRequest {
        tls: ScanRequestTls {
            hardfail: true,
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(request.validate_common().is_err());
}

#[test]
fn rejects_zero_max_concurrent_ciphers() {
    let request = ScanRequest {
        network: ScanRequestNetwork {
            max_concurrent_ciphers: 0,
            ..Default::default()
        },
        ..Default::default()
    };

    assert_common_error_contains(request, "Max concurrent cipher");
}

#[test]
fn rejects_zero_max_concurrent_vulnerability_tests() {
    let request = ScanRequest {
        network: ScanRequestNetwork {
            max_concurrent_vulnerability_tests: 0,
            ..Default::default()
        },
        ..Default::default()
    };

    assert_common_error_contains(request, "Max concurrent vulnerability tests");
}

#[test]
fn rejects_ssl_native_without_certificate_phase() {
    let request = ScanRequest {
        tls: ScanRequestTls {
            ssl_native: true,
            ..Default::default()
        },
        scan: ScanRequestScan {
            proto: ScanRequestProto {
                enabled: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(request.validate_common().is_err());
}

#[test]
fn rejects_additional_ca_without_certificate_phase() {
    let request = ScanRequest {
        tls: ScanRequestTls {
            add_ca: Some("extra-ca.pem".into()),
            ..Default::default()
        },
        scan: ScanRequestScan {
            proto: ScanRequestProto {
                enabled: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(request.validate_common().is_err());
}

#[test]
fn rejects_phone_out_without_certificate_phase() {
    let request = |ocsp: bool| ScanRequest {
        tls: ScanRequestTls {
            phone_out: true,
            ..Default::default()
        },
        scan: ScanRequestScan {
            proto: ScanRequestProto {
                enabled: true,
                ..Default::default()
            },
            certs: ScanRequestCerts {
                ocsp,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert_common_error_contains(request(false), "--phone-out requires a scan");
    request(true)
        .validate_common()
        .expect("a scan with the certificate phase may look revocation up");
}

#[test]
fn rejects_blank_sni_name() {
    let request = ScanRequest {
        tls: ScanRequestTls {
            sni_name: Some(" \t ".to_string()),
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(request.validate_common().is_err());
}

#[test]
fn rejects_invalid_sni_names() {
    for (sni_name, expected) in [
        ("bad host", "Invalid SNI hostname"),
        ("example.com.", "trailing dot"),
        ("192.0.2.1", "not an IP address"),
        ("localhost", "private/local hostnames"),
    ] {
        assert_common_error_contains(
            ScanRequest {
                tls: ScanRequestTls {
                    sni_name: Some(sni_name.to_string()),
                    ..Default::default()
                },
                ..Default::default()
            },
            expected,
        );
    }
}

#[test]
fn rejects_rooted_fqdn_xmpphost() {
    let request = ScanRequest {
        starttls: ScanRequestStarttls {
            xmpp: true,
            xmpphost: Some("chat.example.com.".to_string()),
            ..Default::default()
        },
        ..Default::default()
    };

    assert_common_error_contains(request, "trailing dot");
}

#[test]
fn rejects_incomplete_separate_mtls_files() {
    let missing_certs = ScanRequest {
        tls: ScanRequestTls {
            client_key: Some("client.key".into()),
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(missing_certs.validate_common().is_err());

    let missing_key = ScanRequest {
        tls: ScanRequestTls {
            client_certs: Some("client.crt".into()),
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(missing_key.validate_common().is_err());
}

#[test]
fn accepts_complete_separate_mtls_files() {
    let request = ScanRequest {
        tls: ScanRequestTls {
            client_key: Some("client.key".into()),
            client_certs: Some("client.crt".into()),
            ..Default::default()
        },
        ..Default::default()
    };

    request
        .validate_common()
        .expect("a matching client key and certificate chain should be valid");
}

#[test]
fn rejects_conflicting_mtls_modes() {
    let request = ScanRequest {
        tls: ScanRequestTls {
            mtls_cert: Some("bundle.pem".into()),
            client_key: Some("client.key".into()),
            client_certs: Some("client.crt".into()),
            ..Default::default()
        },
        ..Default::default()
    };

    assert_common_error_contains(request, "Cannot combine --mtls");
}

#[test]
fn rejects_ech_with_client_authentication() {
    let request = ScanRequest {
        tls: ScanRequestTls {
            ech: true,
            mtls_cert: Some("bundle.pem".into()),
            ..Default::default()
        },
        ..Default::default()
    };

    assert_common_error_contains(request, "Cannot combine --ech");
}

#[test]
fn rejects_mtls_key_password_without_key() {
    let request = ScanRequest {
        tls: ScanRequestTls {
            client_key_password: Some("secret".to_string()),
            ..Default::default()
        },
        ..Default::default()
    };

    assert_common_error_contains(request, "--pkpass requires --pk or --mtls");
}

#[test]
fn accepts_key_password_with_combined_mtls_bundle() {
    let request = ScanRequest {
        tls: ScanRequestTls {
            mtls_cert: Some("bundle.pem".into()),
            client_key_password: Some("secret".to_string()),
            ..Default::default()
        },
        ..Default::default()
    };

    request
        .validate_common()
        .expect("combined mTLS bundle may use an encrypted private key");
}

#[test]
fn rejects_invalid_export_hello_format() {
    let request = ScanRequest {
        fingerprint: ScanRequestFingerprint {
            export_hello: Some("raw".to_string()),
            ..Default::default()
        },
        ..Default::default()
    };

    assert_common_error_contains(request, "Unknown --export-hello format");
}

#[test]
fn rejects_invalid_custom_fingerprint_database_paths() {
    let missing = std::env::temp_dir().join(format!(
        "cipherrun_missing_fingerprint_db_{}_{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));

    for (label, fingerprint) in [
        (
            "JA3",
            ScanRequestFingerprint {
                ja3_database: Some(missing.clone()),
                ..Default::default()
            },
        ),
        (
            "JA3S",
            ScanRequestFingerprint {
                ja3s_database: Some(missing.clone()),
                ..Default::default()
            },
        ),
        (
            "JARM",
            ScanRequestFingerprint {
                jarm_database: Some(missing.clone()),
                ..Default::default()
            },
        ),
    ] {
        let request = ScanRequest {
            fingerprint,
            ..Default::default()
        };
        let err = request
            .validate_common()
            .expect_err("missing fingerprint database should fail validation");
        assert!(err.to_string().contains(label));
    }
}

#[cfg(unix)]
#[test]
fn rejects_non_utf8_jarm_database_path_without_prechecking_utf8() {
    let request = ScanRequest {
        fingerprint: ScanRequestFingerprint {
            jarm_database: Some(std::path::PathBuf::from(OsString::from_vec(vec![
                b'j', b'a', b'r', b'm', b'-', 0xff, b'.', b'j', b's', b'o', b'n',
            ]))),
            ..Default::default()
        },
        ..Default::default()
    };

    let err = request
        .validate_common()
        .expect_err("unreadable JARM database should fail validation");
    let message = err.to_string();
    assert!(message.contains("Invalid JARM database"));
    assert!(!message.contains("not valid UTF-8"));
}

#[test]
fn rejects_xmpphost_without_xmpp_starttls() {
    let request = ScanRequest {
        starttls: ScanRequestStarttls {
            smtp: true,
            xmpphost: Some("chat.example.com".to_string()),
            ..Default::default()
        },
        ..Default::default()
    };

    let err = request
        .validate_common()
        .expect_err("xmpphost without XMPP STARTTLS should fail validation");
    assert!(err.to_string().contains("--xmpphost requires"));
}

#[test]
fn rejects_malformed_xmpphost() {
    let request = ScanRequest {
        starttls: ScanRequestStarttls {
            xmpp: true,
            xmpphost: Some("bad host".to_string()),
            ..Default::default()
        },
        ..Default::default()
    };

    let err = request
        .validate_common()
        .expect_err("malformed xmpphost should fail validation");
    assert!(err.to_string().contains("Invalid XMPP hostname"));
}

#[test]
fn rejects_multiple_starttls_protocol_options() {
    let request = ScanRequest {
        starttls: ScanRequestStarttls {
            smtp: true,
            imap: true,
            ..Default::default()
        },
        ..Default::default()
    };

    let err = request
        .validate_common()
        .expect_err("multiple STARTTLS protocols should fail validation");
    assert!(
        err.to_string()
            .contains("Cannot combine multiple STARTTLS protocol options")
    );
}

#[test]
fn baseline_scan_requires_all_without_specific_focus() {
    let request = ScanRequest {
        target: Some("example.com:443".to_string()),
        scan: ScanRequestScan {
            scope: ScanRequestScope {
                all: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(request.baseline_scan_requested());
    assert!(request.should_run_protocol_phase());
    assert!(request.should_run_cipher_phase());
    assert!(request.should_run_certificate_phase());
    assert!(!request.should_run_vulnerability_phase());
    assert!(request.should_calculate_rating());
}

#[test]
fn specific_vulnerability_focus_disables_baseline_scan() {
    let request = ScanRequest {
        target: Some("example.com:443".to_string()),
        scan: ScanRequestScan {
            scope: ScanRequestScope {
                all: true,
                ..Default::default()
            },
            vulns: ScanRequestVulns {
                heartbleed: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(request.has_specific_scan_focus());
    assert!(!request.baseline_scan_requested());
    assert!(!request.should_run_protocol_phase());
    assert!(!request.should_run_cipher_phase());
    assert!(!request.should_run_certificate_phase());
    assert!(request.should_run_vulnerability_phase());
    assert!(!request.should_calculate_rating());
}

#[test]
fn standalone_cipher_focus_pulls_in_protocol_phase() {
    // --each-cipher alone is a specific scan focus (suppresses the baseline),
    // but the cipher phase enumerates ciphers per supported protocol, so the
    // protocol phase must still run or cipher enumeration finds no protocols.
    let request = ScanRequest {
        target: Some("example.com:443".to_string()),
        scan: ScanRequestScan {
            scope: ScanRequestScope {
                all: true,
                ..Default::default()
            },
            ciphers: ScanRequestCiphers {
                each_cipher: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(request.has_specific_scan_focus());
    assert!(!request.baseline_scan_requested());
    assert!(request.should_run_cipher_phase());
    assert!(
        request.should_run_protocol_phase(),
        "cipher-focus scan must also run the protocol phase it depends on"
    );
}

#[test]
fn standalone_protocol_filter_runs_protocol_phase_without_baseline() {
    let request = ScanRequest {
        target: Some("example.com:443".to_string()),
        scan: ScanRequestScan {
            scope: ScanRequestScope {
                all: false,
                ..Default::default()
            },
            proto: ScanRequestProto {
                tls13: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(request.has_specific_scan_focus());
    assert!(!request.baseline_scan_requested());
    assert!(request.should_run_protocol_phase());
    assert!(request.validate_for_scan().is_ok());
    assert_eq!(request.protocols_to_test(), Some(vec![Protocol::TLS13]));
}

#[test]
fn protocol_filter_focus_disables_implicit_baseline_scan() {
    let request = ScanRequest {
        target: Some("example.com:443".to_string()),
        scan: ScanRequestScan {
            scope: ScanRequestScope {
                all: true,
                ..Default::default()
            },
            proto: ScanRequestProto {
                tlsall: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(request.has_specific_scan_focus());
    assert!(!request.baseline_scan_requested());
    assert!(request.should_run_protocol_phase());
    assert!(!request.should_run_cipher_phase());
    assert!(!request.should_run_certificate_phase());
    assert!(!request.should_run_http_headers_phase());
}

#[test]
fn explicit_positive_fingerprint_focus_disables_baseline_scan() {
    let request = ScanRequest {
        target: Some("example.com:443".to_string()),
        scan: ScanRequestScan {
            scope: ScanRequestScope {
                all: true,
                ..Default::default()
            },
            ..Default::default()
        },
        fingerprint: ScanRequestFingerprint {
            explicit_ja3: true,
            ja3: true,
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(request.has_specific_scan_focus());
    assert!(!request.baseline_scan_requested());
    assert!(!request.should_run_protocol_phase());
    assert!(!request.should_run_cipher_phase());
    assert!(!request.should_run_certificate_phase());
    assert!(!request.should_run_http_headers_phase());
    assert!(!request.should_run_client_simulation_phase());
    assert!(!request.should_run_alpn_phase());
    assert!(!request.should_run_intolerance_phase());
    assert!(!request.should_calculate_rating());
    assert!(request.should_run_ja3_fingerprint());
    assert!(!request.should_run_ja3s_fingerprint());
    assert!(!request.should_run_jarm_fingerprint());
}

#[test]
fn explicit_negative_fingerprint_flag_does_not_disable_baseline_scan() {
    let request = ScanRequest {
        target: Some("example.com:443".to_string()),
        scan: ScanRequestScan {
            scope: ScanRequestScope {
                all: true,
                ..Default::default()
            },
            ..Default::default()
        },
        fingerprint: ScanRequestFingerprint {
            explicit_ja3: true,
            ja3: false,
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(!request.has_explicit_fingerprint_focus());
    assert!(request.baseline_scan_requested());
    assert!(!request.should_run_ja3_fingerprint());
    assert!(request.should_run_ja3s_fingerprint());
    assert!(request.should_run_jarm_fingerprint());
}

#[test]
fn rejects_rdp_with_starttls_negotiation() {
    let request = ScanRequest {
        starttls: ScanRequestStarttls {
            rdp: true,
            smtp: true,
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(request.validate_common().is_err());
}

#[test]
fn starttls_protocol_string_is_normalized() {
    let request = ScanRequest {
        starttls: ScanRequestStarttls {
            protocol: Some(" XMPP-Server ".to_string()),
            ..Default::default()
        },
        ..Default::default()
    };

    assert_eq!(
        request.starttls_protocol(),
        Some(crate::starttls::StarttlsProtocol::XMPP)
    );
    assert!(request.validate_common().is_ok());
}

#[test]
fn starttls_port_uses_xmpp_server_port() {
    let request = ScanRequest {
        starttls: ScanRequestStarttls {
            protocol: Some("xmpp-server".to_string()),
            ..Default::default()
        },
        ..Default::default()
    };

    assert_eq!(request.starttls_port(), Some(5269));
}

#[test]
fn all_false_disables_baseline_scan_even_with_target() {
    let request = ScanRequest {
        target: Some("example.com:443".to_string()),
        scan: ScanRequestScan {
            scope: ScanRequestScope {
                all: false,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(!request.baseline_scan_requested());
    assert!(!request.should_run_protocol_phase());
    assert!(!request.should_run_cipher_phase());
    assert!(!request.should_run_certificate_phase());
    assert!(!request.should_calculate_rating());
    assert!(request.validate_for_scan().is_err());
}

#[test]
fn cipher_focus_requests_full_enumeration() {
    let request = ScanRequest {
        scan: ScanRequestScan {
            ciphers: ScanRequestCiphers {
                server_preference: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(request.should_enumerate_all_ciphers());
}

#[test]
fn baseline_scan_enumerates_legacy_cipher_suites() {
    let mut request = ScanRequest {
        target: Some("example.com:443".to_string()),
        scan: ScanRequestScan {
            scope: ScanRequestScope {
                all: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(request.baseline_scan_requested());
    assert!(request.should_enumerate_all_ciphers());

    // Without a baseline or a cipher focus, only the recommended set is used.
    request.scan.scope.all = false;
    assert!(!request.should_enumerate_all_ciphers());
}

#[test]
fn ocsp_runs_certificate_phase_without_baseline() {
    let request = ScanRequest {
        target: Some("example.com:443".to_string()),
        scan: ScanRequestScan {
            scope: ScanRequestScope {
                all: true,
                ..Default::default()
            },
            certs: ScanRequestCerts {
                ocsp: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(!request.baseline_scan_requested());
    assert!(request.should_run_certificate_phase());
    assert!(!request.should_calculate_rating());
}

#[test]
fn explicit_certificate_analysis_runs_without_baseline() {
    let request = ScanRequest {
        target: Some("example.com:443".to_string()),
        scan: ScanRequestScan {
            certs: ScanRequestCerts {
                analyze_certificates: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(request.has_specific_scan_focus());
    assert!(!request.baseline_scan_requested());
    assert!(request.should_run_certificate_phase());
    assert!(!request.should_calculate_rating());
}

#[test]
fn probe_status_focus_disables_baseline_scan() {
    let request = ScanRequest {
        target: Some("example.com:443".to_string()),
        scan: ScanRequestScan {
            scope: ScanRequestScope {
                all: true,
                ..Default::default()
            },
            prefs: ScanRequestPrefs {
                probe_status: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(request.has_specific_scan_focus());
    assert!(!request.baseline_scan_requested());
    assert!(!request.should_run_protocol_phase());
    assert!(!request.should_run_cipher_phase());
    assert!(!request.should_run_certificate_phase());
    assert!(!request.should_calculate_rating());
    assert!(request.should_collect_preflight_data());
}

#[test]
fn pre_handshake_focus_disables_baseline_scan() {
    let request = ScanRequest {
        target: Some("example.com:443".to_string()),
        scan: ScanRequestScan {
            scope: ScanRequestScope {
                all: true,
                ..Default::default()
            },
            prefs: ScanRequestPrefs {
                pre_handshake: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(request.has_specific_scan_focus());
    assert!(!request.baseline_scan_requested());
    assert!(!request.should_run_protocol_phase());
    assert!(!request.should_run_cipher_phase());
    assert!(!request.should_run_certificate_phase());
    assert!(!request.should_run_http_headers_phase());
    assert!(!request.should_run_alpn_phase());
    assert!(!request.should_run_intolerance_phase());
    assert!(!request.should_calculate_rating());
    assert!(request.should_collect_preflight_data());
}

#[test]
fn explicit_client_simulation_runs_without_baseline() {
    let request = ScanRequest {
        target: Some("example.com:443".to_string()),
        scan: ScanRequestScan {
            scope: ScanRequestScope {
                all: false,
                ..Default::default()
            },
            ..Default::default()
        },
        fingerprint: ScanRequestFingerprint {
            client_simulation: true,
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(request.has_specific_scan_focus());
    assert!(!request.baseline_scan_requested());
    assert!(request.should_run_client_simulation_phase());
    assert!(!request.should_run_http_headers_phase());
    assert!(!request.should_run_alpn_phase());
    assert!(!request.should_run_intolerance_phase());
}

#[test]
fn explicit_header_focus_runs_without_other_advanced_baseline_phases() {
    let request = ScanRequest {
        target: Some("example.com:443".to_string()),
        scan: ScanRequestScan {
            scope: ScanRequestScope {
                all: true,
                ..Default::default()
            },
            prefs: ScanRequestPrefs {
                headers: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(!request.baseline_scan_requested());
    assert!(request.should_run_http_headers_phase());
    assert!(!request.should_run_client_simulation_phase());
    assert!(!request.should_run_alpn_phase());
    assert!(!request.should_run_intolerance_phase());
}

#[test]
fn signature_focus_does_not_drag_advanced_baseline_phases() {
    let request = ScanRequest {
        target: Some("example.com:443".to_string()),
        scan: ScanRequestScan {
            scope: ScanRequestScope {
                all: true,
                ..Default::default()
            },
            ciphers: ScanRequestCiphers {
                show_sigs: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(!request.baseline_scan_requested());
    assert!(!request.should_run_http_headers_phase());
    assert!(!request.should_run_client_simulation_phase());
    assert!(!request.should_run_alpn_phase());
    assert!(!request.should_run_intolerance_phase());
}

#[test]
fn all_false_disables_implicit_default_fingerprints() {
    let request = ScanRequest {
        target: Some("example.com:443".to_string()),
        scan: ScanRequestScan {
            scope: ScanRequestScope {
                all: false,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(!request.should_run_fingerprint_phase());
    assert!(!request.should_run_ja3_fingerprint());
    assert!(!request.should_run_ja3s_fingerprint());
    assert!(!request.should_run_jarm_fingerprint());
}

#[test]
fn explicit_fingerprint_request_survives_all_false() {
    let request = ScanRequest {
        target: Some("example.com:443".to_string()),
        scan: ScanRequestScan {
            scope: ScanRequestScope {
                all: false,
                ..Default::default()
            },
            ..Default::default()
        },
        fingerprint: ScanRequestFingerprint {
            ja3: true,
            explicit_ja3: true,
            ..Default::default()
        },
        ..Default::default()
    };

    assert!(request.should_run_fingerprint_phase());
    assert!(request.should_run_ja3_fingerprint());
    assert!(!request.should_run_ja3s_fingerprint());
    assert!(!request.should_run_jarm_fingerprint());
}

/// Behind `socks5h://` the proxy resolves a hostname target and picks the
/// address, so `-4`/`-6` and `--resolvers` are refused unless `--ip` or an
/// address target pins the address (the SSH probe refuses them too).
#[test]
fn socks5h_refuses_family_and_resolver_flags_it_cannot_enforce() {
    let request = |target: &str, proxy: &str, ip: Option<&str>, network: ScanRequestNetwork| {
        ScanRequest {
            target: Some(target.to_string()),
            ip: ip.map(str::to_string),
            network: ScanRequestNetwork {
                proxy: Some(proxy.to_string()),
                allow_private: true,
                ..network
            },
            ..protocol_scan()
        }
        .validate_for_scan()
    };
    fn protocol_scan() -> ScanRequest {
        let mut request = ScanRequest::default();
        request.scan.proto.enabled = true;
        request
    }
    let ipv4 = || ScanRequestNetwork {
        ipv4_only: true,
        ..Default::default()
    };
    let ipv6 = || ScanRequestNetwork {
        ipv6_only: true,
        ..Default::default()
    };
    let resolvers = || ScanRequestNetwork {
        resolvers: vec!["9.9.9.9".to_string()],
        ..Default::default()
    };
    let socks5h = "socks5h://127.0.0.1:1080";

    let family = request("example.com", socks5h, None, ipv4()).unwrap_err();
    assert!(
        family.to_string().contains("-4/-6 cannot be enforced"),
        "{family}"
    );
    assert!(request("example.com:8443", socks5h, None, ipv6()).is_err());
    let resolver = request("example.com", socks5h, None, resolvers()).unwrap_err();
    assert!(
        resolver.to_string().contains("--resolvers cannot be used"),
        "{resolver}"
    );

    // Enforceable: a pinned address of the requested family, an address
    // target, a locally resolving proxy, or no flag that needs local DNS.
    assert!(request("example.com", socks5h, Some("127.0.0.1"), ipv4()).is_ok());
    assert!(request("example.com", socks5h, Some("::1"), ipv6()).is_ok());
    assert!(request("example.com", socks5h, Some("127.0.0.1"), resolvers()).is_ok());
    assert!(request("127.0.0.1", socks5h, None, ipv4()).is_ok());
    assert!(request("[::1]:443", socks5h, None, ipv6()).is_ok());
    assert!(request("example.com", "socks5://127.0.0.1:1080", None, ipv4()).is_ok());
    assert!(request("example.com", "127.0.0.1:3128", None, resolvers()).is_ok());
    assert!(request("example.com", socks5h, None, ScanRequestNetwork::default()).is_ok());
    let no_proxy = ScanRequest {
        target: Some("example.com".to_string()),
        network: ipv4(),
        ..protocol_scan()
    };
    assert!(no_proxy.validate_for_scan().is_ok());
}
