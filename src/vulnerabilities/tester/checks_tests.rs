use crate::ciphers::CipherSuite;
use crate::ciphers::tester::{CipherCounts, ProtocolCipherSummary};
use crate::protocols::Protocol;
use crate::utils::network::Target;
use crate::vulnerabilities::{Severity, VulnerabilityType};
use std::net::TcpListener;

fn make_cipher(encryption: &str, bits: u16, export: bool) -> CipherSuite {
    CipherSuite {
        hexcode: "002F".to_string(),
        openssl_name: format!("TEST-{}", encryption),
        iana_name: format!("TLS_TEST_{}", encryption),
        protocol: "TLSv1.2".to_string(),
        key_exchange: "RSA".to_string(),
        authentication: "RSA".to_string(),
        encryption: encryption.to_string(),
        mac: "SHA256".to_string(),
        bits,
        export,
    }
}

fn summary_with_ciphers(
    protocol: Protocol,
    ciphers: Vec<CipherSuite>,
    counts: CipherCounts,
) -> ProtocolCipherSummary {
    ProtocolCipherSummary {
        protocol,
        supported_ciphers: ciphers,
        server_ordered: false,
        cipher_order: crate::ciphers::tester::CipherOrder::Client,
        server_preference: Vec::new(),
        preferred_cipher: None,
        counts,
        avg_handshake_time_ms: None,
        failed_probes: 0,
    }
}

async fn sslv2_responder(
    response: [u8; 3],
    requests: usize,
) -> (Target, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("SSLv2 fixture listener should bind");
    let address = listener
        .local_addr()
        .expect("SSLv2 fixture address should exist");
    let server = tokio::spawn(async move {
        for _ in 0..requests {
            let (mut socket, _) = listener.accept().await.expect("DROWN probe should connect");
            let mut record_header = [0; 2];
            socket
                .read_exact(&mut record_header)
                .await
                .expect("DROWN probe should send an SSLv2 record");
            assert_ne!(record_header[0] & 0x80, 0, "expected SSLv2 record framing");
            let mut body = vec![
                0;
                usize::from(u16::from_be_bytes([
                    record_header[0] & 0x7f,
                    record_header[1]
                ]))
            ];
            socket
                .read_exact(&mut body)
                .await
                .expect("DROWN probe should send the whole SSLv2 record");
            socket
                .write_all(&response)
                .await
                .expect("SSLv2 response should send");
            tokio::spawn(async move {
                crate::utils::test_support::finish_reply(&mut socket).await;
            });
        }
    });
    let target = Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()])
        .expect("SSLv2 fixture target should build");
    (target, server)
}

// --- test_drown ---

#[tokio::test]
async fn test_drown_maps_confirmed_sslv2_oracle_to_high_severity() {
    let (target, server) = sslv2_responder([0x80, 0x01, 0x04], 2).await;

    let result = super::VulnerabilityScanner::new(target)
        .test_drown()
        .await
        .expect("confirmed SSLv2 probes should produce a DROWN result");
    server.await.expect("SSLv2 responder should finish");

    assert!(result.vulnerable);
    assert!(!result.inconclusive);
    assert_eq!(result.severity, Severity::High);
}

#[tokio::test]
async fn test_drown_maps_rejected_sslv2_probe_to_inconclusive() {
    let (target, server) = sslv2_responder([0x80, 0x01, 0x00], 1).await;

    let result = super::VulnerabilityScanner::new(target)
        .test_drown()
        .await
        .expect("rejected SSLv2 probes should produce a DROWN result");
    server.await.expect("SSLv2 responder should finish");

    assert!(!result.vulnerable);
    assert!(result.inconclusive);
    assert_eq!(result.severity, Severity::Info);
}

#[tokio::test]
async fn test_drown_inactive_target_is_inconclusive() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let target = Target::with_ips(
        "localhost".to_string(),
        port,
        vec!["127.0.0.1".parse().unwrap()],
    )
    .unwrap();

    let scanner = super::VulnerabilityScanner::new(target);
    let result = scanner.test_drown().await.unwrap();
    assert!(!result.vulnerable);
    assert!(
        result.inconclusive,
        "inactive target must not be reported as a clean DROWN pass: {}",
        result.details
    );
    assert!(result.details.to_ascii_lowercase().contains("inconclusive"));
}

// --- test_poodle_ssl ---

#[tokio::test]
async fn test_poodle_ssl_inactive_target_is_inconclusive() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let target = Target::with_ips(
        "localhost".to_string(),
        port,
        vec!["127.0.0.1".parse().unwrap()],
    )
    .unwrap();

    let scanner = super::VulnerabilityScanner::new(target);
    let result = scanner.test_poodle_ssl().await.unwrap();
    assert!(!result.vulnerable);
    assert!(
        result.inconclusive,
        "inactive target must not be reported as a clean POODLE pass: {}",
        result.details
    );
    assert!(result.details.to_ascii_lowercase().contains("inconclusive"));
}

#[tokio::test]
async fn test_poodle_ssl_open_tcp_with_rejected_probe_is_conclusive() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _pacer = crate::utils::test_support::fast_backend_pacer(addr);
    let server = tokio::spawn(async move {
        // A hello the fixture resets is probed again after the
        // (fast) cooldown, so it keeps accepting.
        loop {
            let (socket, _) = listener.accept().await.expect("fixture should accept");
            drop(socket);
        }
    });
    let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()]).unwrap();

    let result = super::VulnerabilityScanner::new(target)
        .test_poodle_ssl()
        .await
        .unwrap();

    server.abort();
    assert!(!result.vulnerable);
    assert!(!result.inconclusive);
    assert_eq!(result.severity, Severity::Info);
    assert_eq!(result.details, "Server does not support SSLv3");
}

#[tokio::test]
async fn test_target_accepts_tcp_on_open_and_closed_ports() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = listener.accept().await;
    });
    let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()]).unwrap();
    assert!(
        super::VulnerabilityScanner::new(target)
            .target_accepts_tcp()
            .await
            .unwrap()
    );

    let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed.local_addr().unwrap();
    drop(closed);
    let target = Target::with_ips(
        "localhost".to_string(),
        closed_addr.port(),
        vec![closed_addr.ip()],
    )
    .unwrap();
    assert!(
        !super::VulnerabilityScanner::new(target)
            .target_accepts_tcp()
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn test_target_accepts_tcp_rejects_empty_ip_list() {
    let target = Target {
        hostname: "example.com".to_string(),
        port: 443,
        ip_addresses: Vec::new(),
    };
    let scanner = super::VulnerabilityScanner::new(target);

    assert!(matches!(
        scanner.target_accepts_tcp().await,
        Err(crate::TlsError::NoSocketAddresses)
    ));
}

// --- test_renegotiation ---

#[tokio::test]
async fn test_renegotiation_inactive_target_is_inconclusive() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let target = Target::with_ips(
        "localhost".to_string(),
        port,
        vec!["127.0.0.1".parse().unwrap()],
    )
    .unwrap();

    let scanner = super::VulnerabilityScanner::new(target);
    let results = scanner.test_renegotiation().await.unwrap();
    let types: Vec<_> = results.iter().map(|r| r.vuln_type).collect();
    assert_eq!(
        types,
        [
            VulnerabilityType::Renegotiation,
            VulnerabilityType::ClientInitiatedRenegotiation
        ]
    );
    for result in &results {
        assert!(!result.vulnerable);
        assert!(
            result.inconclusive,
            "inactive target must not be reported as a clean renegotiation pass: {}",
            result.details
        );
    }
    assert!(results[0].details.to_ascii_lowercase().contains("unclear"));
    assert_eq!(results[0].cve.as_deref(), Some("CVE-2009-3555"));
    assert!(!results[0].details.contains("CVE-2011-1473"));
    assert_eq!(results[1].cve.as_deref(), Some("CVE-2011-1473"));
    assert!(results[1].details.contains("not tested"));
}

// --- test_padding_oracle_2016 ---

#[tokio::test]
async fn test_padding_oracle_2016_inactive_target_is_inconclusive() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let target = Target::with_ips(
        "localhost".to_string(),
        port,
        vec!["127.0.0.1".parse().unwrap()],
    )
    .unwrap();

    let scanner = super::VulnerabilityScanner::new(target);
    let result = scanner.test_padding_oracle_2016().await.unwrap();
    assert!(!result.vulnerable);
    assert!(
        result.inconclusive,
        "inactive target must not be reported as a clean padding-oracle pass: {}",
        result.details
    );
    assert!(result.details.to_ascii_lowercase().contains("inconclusive"));
}

// --- test_early_data ---

#[tokio::test]
async fn test_early_data_inactive_target_is_inconclusive() {
    crate::utils::insecure_tls::ensure_ring_provider();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let target = Target::with_ips(
        "localhost".to_string(),
        port,
        vec!["127.0.0.1".parse().unwrap()],
    )
    .unwrap();

    let scanner = super::VulnerabilityScanner::new(target);
    let result = scanner.test_early_data().await.unwrap();
    assert!(!result.vulnerable);
    assert!(
        result.inconclusive,
        "inactive target must not be reported as a clean Early Data pass: {}",
        result.details
    );
    assert!(result.details.to_ascii_lowercase().contains("inconclusive"));
}

/// Regression: on a TLS 1.2 server rustls cannot handshake with (CBC-only
/// here, DHE-only in the lab) the 0-RTT warm-up failed and the check said
/// "target did not provide a usable TLS response". Without TLS 1.3 there is
/// no 0-RTT, so it is not vulnerable.
#[tokio::test]
async fn test_early_data_without_tls13_is_not_vulnerable() {
    crate::utils::insecure_tls::ensure_ring_provider();
    let acceptor = crate::vulnerabilities::test_support::legacy_cipher_acceptor(
        openssl::ssl::SslVersion::TLS1_2,
        "ECDHE-ECDSA-AES128-SHA",
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for socket in listener.incoming().flatten() {
            drop(acceptor.accept(socket));
        }
    });
    let target = Target::with_ips(
        "localhost".to_string(),
        port,
        vec!["127.0.0.1".parse().unwrap()],
    )
    .unwrap();

    let result = super::VulnerabilityScanner::new(target)
        .test_early_data()
        .await
        .unwrap();
    assert!(!result.vulnerable);
    assert!(!result.inconclusive, "{}", result.details);
    assert!(result.details.contains("TLS 1.3"), "{}", result.details);
}

/// A failed TLS 1.3 probe leaves an inconclusive 0-RTT result inconclusive.
#[tokio::test]
async fn test_early_data_failed_tls13_probe_stays_inconclusive() {
    let scanner = super::VulnerabilityScanner::new(Target {
        hostname: "example.com".to_string(),
        port: 443,
        ip_addresses: Vec::new(),
    });
    assert!(scanner.offers_tls13().await);
    let result = scanner.test_early_data().await.unwrap();
    assert!(result.inconclusive, "{}", result.details);
}

// --- test_lucky13 ---

#[tokio::test]
async fn test_lucky13_inactive_target_is_inconclusive() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let target = Target::with_ips(
        "localhost".to_string(),
        port,
        vec!["127.0.0.1".parse().unwrap()],
    )
    .unwrap();

    let scanner = super::VulnerabilityScanner::new(target);
    let result = scanner.test_lucky13().await.unwrap();
    assert!(!result.vulnerable);
    assert!(
        result.inconclusive,
        "inactive target must not be reported as a clean Lucky13 pass: {}",
        result.details
    );
    assert!(result.details.to_ascii_lowercase().contains("inconclusive"));
}

// --- rc4_probe_verdict ---

#[test]
fn rc4_probe_verdict_supported_is_vulnerable() {
    let supported = vec!["RC4-SHA".to_string()];
    let result = super::super::cipher_checks::rc4_probe_verdict(&supported, false);
    assert!(result.vulnerable);
    assert!(!result.inconclusive);
    assert_eq!(result.vuln_type, VulnerabilityType::RC4);
    assert_eq!(result.severity, Severity::Medium);
    assert!(result.details.contains("RC4-SHA"));
}

#[test]
fn rc4_probe_verdict_none_supported_is_not_vulnerable() {
    let result = super::super::cipher_checks::rc4_probe_verdict(&[], false);
    assert!(!result.vulnerable);
    assert!(!result.inconclusive);
    assert_eq!(result.severity, Severity::Info);
}

#[test]
fn rc4_probe_verdict_inconclusive_when_unclassified() {
    let result = super::super::cipher_checks::rc4_probe_verdict(&[], true);
    assert!(!result.vulnerable);
    assert!(result.inconclusive);
}

#[test]
fn rc4_probe_verdict_supported_overrides_inconclusive() {
    let supported = vec!["ECDHE-RSA-RC4-SHA".to_string()];
    let result = super::super::cipher_checks::rc4_probe_verdict(&supported, true);
    assert!(result.vulnerable);
    assert!(!result.inconclusive);
}

/// A raw TLS peer that answers a ClientHello with a ServerHello only when it
/// offers `suite` (and, for `tls13_only`, the TLS 1.3 supported_versions
/// extension), and with a handshake_failure alert otherwise.
async fn single_suite_server(suite: u16, tls13_only: bool) -> Target {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut header = [0u8; 5];
            if socket.read_exact(&mut header).await.is_err() {
                continue;
            }
            let mut hello = header.to_vec();
            hello.resize(
                5 + usize::from(u16::from_be_bytes([header[3], header[4]])),
                0,
            );
            if socket.read_exact(&mut hello[5..]).await.is_err() {
                continue;
            }
            let offers_tls13 =
                crate::vulnerabilities::test_support::offered_extension_types(&hello)
                    .contains(&0x002b);
            let accepted = crate::vulnerabilities::test_support::offered_cipher_suites(&hello)
                .contains(&suite)
                && (offers_tls13 || !tls13_only);
            let reply = if accepted {
                let mut server_hello = vec![0x02, 0x00, 0x00, 0x26, 0x03, 0x03];
                server_hello.extend_from_slice(&[0x11; 32]);
                server_hello.push(0x00);
                server_hello.extend_from_slice(&suite.to_be_bytes());
                server_hello.push(0x00);
                let mut record = vec![0x16, 0x03, 0x03, 0x00, 0x2a];
                record.extend_from_slice(&server_hello);
                record
            } else {
                vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]
            };
            let _ = socket.write_all(&reply).await;
        }
    });
    crate::vulnerabilities::test_support::localhost_target(port)
}

#[tokio::test]
async fn test_rc4_detects_a_server_limited_to_dhe_dss_rc4() {
    // DHE-DSS-RC4-SHA (and the PSK, Kerberos and export RC4 suites) were not
    // offered, so a server limited to them passed the RC4 check.
    let scanner = super::VulnerabilityScanner::new(single_suite_server(0x0066, false).await);
    let result = scanner.test_rc4().await.unwrap();
    assert!(result.vulnerable, "{result:?}");
    assert!(result.details.contains("DHE-DSS-RC4-SHA"), "{result:?}");
}

#[tokio::test]
async fn test_null_detects_psk_and_tls13_integrity_only_suites() {
    for (suite, tls13_only, name) in [
        (0x002c, false, "PSK-NULL-SHA"),
        (0xc0b4, true, "TLS_SHA256_SHA256"),
    ] {
        let scanner =
            super::VulnerabilityScanner::new(single_suite_server(suite, tls13_only).await);
        let result = scanner.test_null_ciphers().await.unwrap();
        assert!(result.vulnerable, "{name}: {result:?}");
        assert!(result.details.contains(name), "{result:?}");
    }
}

// --- null_probe_verdict ---

#[test]
fn null_probe_verdict_supported_is_vulnerable() {
    let supported = vec!["NULL-SHA".to_string()];
    let result = super::super::cipher_checks::null_probe_verdict(&supported, false);
    assert!(result.vulnerable);
    assert!(!result.inconclusive);
    assert_eq!(result.vuln_type, VulnerabilityType::NullCipher);
    assert_eq!(result.severity, Severity::Critical);
}

#[test]
fn null_probe_verdict_none_supported_is_not_vulnerable() {
    let result = super::super::cipher_checks::null_probe_verdict(&[], false);
    assert!(!result.vulnerable);
    assert!(!result.inconclusive);
}

#[test]
fn null_probe_verdict_inconclusive_when_unclassified() {
    let result = super::super::cipher_checks::null_probe_verdict(&[], true);
    assert!(!result.vulnerable);
    assert!(result.inconclusive);
}

// --- evaluate_export ---

#[test]
fn evaluate_export_empty_summaries() {
    let result = super::super::cipher_checks::evaluate_export(std::iter::empty());
    assert!(!result.vulnerable);
    assert!(result.inconclusive);
    assert_eq!(result.vuln_type, VulnerabilityType::FREAK);
}

#[test]
fn evaluate_export_without_export_cipher_evidence_is_a_clean_result() {
    let summary = summary_with_ciphers(
        Protocol::TLS12,
        vec![make_cipher("AES128-GCM", 128, false)],
        CipherCounts::default(),
    );

    let result =
        super::super::cipher_checks::evaluate_export(std::iter::once((Protocol::TLS12, &summary)));

    assert!(!result.vulnerable);
    assert!(!result.inconclusive);
    assert_eq!(result.details, "Server does not support EXPORT ciphers");
    assert_eq!(result.severity, Severity::Info);
}

#[test]
fn evaluate_export_with_export_ciphers() {
    let counts = CipherCounts {
        total: 1,
        export_ciphers: 1,
        ..Default::default()
    };
    let summary = summary_with_ciphers(Protocol::TLS10, Vec::new(), counts);
    let result =
        super::super::cipher_checks::evaluate_export(std::iter::once((Protocol::TLS10, &summary)));
    assert!(result.vulnerable);
    assert_eq!(result.severity, Severity::High);
}

// --- evaluate_beast ---

#[test]
fn evaluate_beast_no_summary() {
    let result = super::super::cipher_checks::evaluate_beast(None, None, &[]);
    assert!(!result.vulnerable);
    assert_eq!(result.vuln_type, VulnerabilityType::BEAST);
    assert_eq!(result.severity, Severity::Info);
}

#[test]
fn tls_fallback_severity_reflects_vulnerability_and_protocol_support() {
    assert_eq!(super::tls_fallback_severity(false, false), Severity::Info);
    assert_eq!(super::tls_fallback_severity(false, true), Severity::Info);
    assert_eq!(super::tls_fallback_severity(true, false), Severity::High);
    assert_eq!(super::tls_fallback_severity(true, true), Severity::Medium);
}

#[test]
fn poodle_variant_results_map_supported_findings_and_skip_base_probes() {
    use crate::vulnerabilities::poodle::{PoodleVariant, PoodleVariantResult};

    for (variant, expected_type, expected_severity) in [
        (
            PoodleVariant::ZombiePoodle,
            VulnerabilityType::ZombiePoodle,
            Severity::High,
        ),
        (
            PoodleVariant::GoldenDoodle,
            VulnerabilityType::GoldenDoodle,
            Severity::High,
        ),
        (
            PoodleVariant::SleepingPoodle,
            VulnerabilityType::SleepingPoodle,
            Severity::Medium,
        ),
        (
            PoodleVariant::OpenSsl0Length,
            VulnerabilityType::OpenSsl0Length,
            Severity::High,
        ),
    ] {
        let result = super::poodle_variant_result(PoodleVariantResult {
            variant,
            vulnerable: true,
            inconclusive: false,
            details: "confirmed by fixture".to_string(),
            timing_data: None,
        })
        .expect("variant should map to a vulnerability result");
        assert_eq!(result.vuln_type, expected_type);
        assert_eq!(result.severity, expected_severity);
        assert!(result.vulnerable);

        let safe_result = super::poodle_variant_result(PoodleVariantResult {
            variant,
            vulnerable: false,
            inconclusive: true,
            details: "inconclusive timing evidence".to_string(),
            timing_data: None,
        })
        .expect("variant should map to a vulnerability result");
        assert_eq!(safe_result.severity, Severity::Info);
        assert!(safe_result.inconclusive);
    }

    for variant in [PoodleVariant::SslV3, PoodleVariant::Tls] {
        assert!(
            super::poodle_variant_result(PoodleVariantResult {
                variant,
                vulnerable: false,
                inconclusive: true,
                details: "base probe is represented separately".to_string(),
                timing_data: None,
            })
            .is_none()
        );
    }
}

#[test]
fn padding_oracle_result_preserves_vulnerability_and_uncertainty() {
    use crate::vulnerabilities::padding_oracle_2016::PaddingOracle2016Result;

    let vulnerable = super::padding_oracle_2016_result(PaddingOracle2016Result {
        vulnerable: true,
        inconclusive: false,
        cbc_supported: true,
        details: "record_overflow".to_string(),
    });
    assert!(vulnerable.vulnerable);
    assert!(!vulnerable.inconclusive);
    assert_eq!(vulnerable.severity, Severity::High);
    assert_eq!(vulnerable.cve.as_deref(), Some("CVE-2016-2107"));
    assert_eq!(vulnerable.cwe.as_deref(), Some("CWE-203"));

    let uncertain = super::padding_oracle_2016_result(PaddingOracle2016Result {
        vulnerable: false,
        inconclusive: true,
        cbc_supported: true,
        details: "silent".to_string(),
    });
    assert!(!uncertain.vulnerable);
    assert!(uncertain.inconclusive);
    assert_eq!(uncertain.severity, Severity::Info);

    // Regression: a CBC server answering bad_record_mac stayed inconclusive.
    let clean = super::padding_oracle_2016_result(PaddingOracle2016Result {
        vulnerable: false,
        inconclusive: false,
        cbc_supported: true,
        details: "bad_record_mac".to_string(),
    });
    assert!(!clean.inconclusive);
    assert_eq!(clean.severity, Severity::Info);
}

#[tokio::test]
async fn test_beast_inactive_target_is_inconclusive() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let target = Target::with_ips(
        "localhost".to_string(),
        port,
        vec!["127.0.0.1".parse().unwrap()],
    )
    .unwrap();

    let scanner = super::VulnerabilityScanner::new(target);
    let result = scanner.test_beast().await.unwrap();
    assert!(!result.vulnerable);
    assert!(
        result.inconclusive,
        "inactive target must not be reported as a clean BEAST pass: {}",
        result.details
    );
    assert!(result.details.to_ascii_lowercase().contains("inconclusive"));
}

#[tokio::test]
async fn test_beast_open_tcp_with_rejected_legacy_probes_is_not_inconclusive() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _pacer = crate::utils::test_support::fast_backend_pacer(addr);
    let server = tokio::spawn(async move {
        // A hello the fixture resets is probed again after the
        // (fast) cooldown, so it keeps accepting.
        loop {
            let (socket, _) = listener.accept().await.expect("fixture should accept");
            drop(socket);
        }
    });
    let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()]).unwrap();

    let result = super::VulnerabilityScanner::new(target)
        .test_beast()
        .await
        .unwrap();

    server.abort();
    assert!(!result.vulnerable);
    assert!(!result.inconclusive);
    assert!(
        result
            .details
            .contains("does not support TLS 1.0 or SSL 3.0")
    );
}

#[tokio::test]
async fn test_beast_open_tcp_with_malformed_legacy_responses_is_inconclusive() {
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for index in 0..3 {
            let (mut socket, _) =
                tokio::time::timeout(std::time::Duration::from_secs(3), listener.accept())
                    .await
                    .expect("scanner should make both protocol probes and a TCP check")
                    .expect("listener should accept scanner connection");
            if index < 2 {
                crate::utils::test_support::read_tls_record(&mut socket).await;
                socket
                    .write_all(&[0x16, 0x03, 0x03, 0x00, 0x01, 0x01])
                    .await
                    .expect("server should send malformed handshake response");
                tokio::spawn(async move {
                    crate::utils::test_support::finish_reply(&mut socket).await;
                });
            }
        }
    });
    let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()]).unwrap();

    let result = super::VulnerabilityScanner::new(target)
        .test_beast()
        .await
        .unwrap();

    server.await.unwrap();
    assert!(!result.vulnerable);
    assert!(result.inconclusive);
    assert!(
        result
            .details
            .contains("could not determine TLS 1.0 / SSL 3.0 support")
    );
}

#[tokio::test]
async fn test_beast_detects_cbc_on_a_local_tls10_server() {
    use openssl::asn1::Asn1Time;
    use openssl::bn::BigNum;
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::rsa::Rsa;
    use openssl::ssl::{SslAcceptor, SslMethod, SslOptions, SslVersion};
    use openssl::x509::{X509Builder, X509NameBuilder};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::time::Duration;

    let key = PKey::from_rsa(Rsa::generate(2048).expect("test RSA key should generate"))
        .expect("test key should build");
    let mut name = X509NameBuilder::new().expect("test certificate name should build");
    name.append_entry_by_text("CN", "localhost")
        .expect("common name should be set");
    let name = name.build();
    let mut certificate = X509Builder::new().expect("test certificate should build");
    certificate
        .set_version(2)
        .expect("certificate version should be set");
    let serial = BigNum::from_u32(1)
        .expect("serial should build")
        .to_asn1_integer()
        .expect("serial should convert");
    certificate
        .set_serial_number(&serial)
        .expect("serial should be set");
    certificate
        .set_subject_name(&name)
        .expect("subject should be set");
    certificate
        .set_issuer_name(&name)
        .expect("issuer should be set");
    certificate
        .set_pubkey(&key)
        .expect("public key should be set");
    certificate
        .set_not_before(&Asn1Time::days_from_now(0).expect("start time should build"))
        .expect("start time should be set");
    certificate
        .set_not_after(&Asn1Time::days_from_now(1).expect("end time should build"))
        .expect("end time should be set");
    certificate
        .sign(&key, MessageDigest::sha256())
        .expect("certificate should be signed");

    let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls())
        .expect("test TLS acceptor should build");
    acceptor
        .set_private_key(&key)
        .expect("test server key should be set");
    acceptor
        .set_certificate(&certificate.build())
        .expect("test certificate should be set");
    acceptor
        .set_cipher_list("AES128-SHA:@SECLEVEL=0")
        .expect("CBC cipher should be enabled");
    acceptor.set_security_level(0);
    acceptor
        .set_min_proto_version(Some(SslVersion::TLS1))
        .expect("TLS 1.0 minimum should be set");
    acceptor
        .set_max_proto_version(Some(SslVersion::TLS1))
        .expect("TLS 1.0 maximum should be set");
    acceptor.clear_options(SslOptions::NO_TLSV1);

    let listener = TcpListener::bind("127.0.0.1:0").expect("local listener should bind");
    listener
        .set_nonblocking(true)
        .expect("listener should be nonblocking");
    let addr = listener.local_addr().expect("local address should exist");
    let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
        .expect("loopback target should be valid");
    let accepting = Arc::new(AtomicBool::new(true));
    let server_accepting = accepting.clone();
    let acceptor = acceptor.build();
    let server = std::thread::spawn(move || {
        let mut handshakes = Vec::new();
        while server_accepting.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream
                        .set_nonblocking(false)
                        .expect("accepted TLS stream should be blocking for OpenSSL");
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                    let acceptor = acceptor.clone();
                    handshakes.push(std::thread::spawn(move || acceptor.accept(stream)));
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
        let mut handshake_errors = Vec::new();
        for handshake in handshakes {
            match handshake.join() {
                Ok(Ok(_)) => {}
                Ok(Err(error)) => handshake_errors.push(error.to_string()),
                Err(_) => handshake_errors.push("handshake thread panicked".to_string()),
            }
        }
        handshake_errors
    });

    let result = super::VulnerabilityScanner::new(target)
        .test_beast()
        .await
        .expect("local TLS 1.0 BEAST scan should complete");

    accepting.store(false, Ordering::Relaxed);
    let handshake_errors = server.join().expect("local TLS server should stop");
    assert!(
        result.vulnerable,
        "TLS 1.0 CBC should be detected: {result:?}; server handshake errors: {handshake_errors:?}"
    );
    assert!(
        !result.inconclusive,
        "CBC evidence should be conclusive: {result:?}"
    );
}

#[tokio::test]
async fn test_inactive_target_does_not_trigger_other_vulnerability_verdicts() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let target = Target::with_ips(
        "localhost".to_string(),
        port,
        vec!["127.0.0.1".parse().unwrap()],
    )
    .unwrap();
    let scanner = super::VulnerabilityScanner::new(target);

    for (name, result) in [
        (
            "starttls injection",
            scanner.test_starttls_injection().await,
        ),
        ("RC4", scanner.test_rc4().await),
        ("null ciphers", scanner.test_null_ciphers().await),
        ("export ciphers", scanner.test_export_ciphers().await),
        ("TLS fallback", scanner.test_tls_fallback().await),
        ("compression", scanner.test_compression().await),
        ("Heartbleed", scanner.test_heartbleed().await),
        ("CCS", scanner.test_ccs().await),
        ("Ticketbleed", scanner.test_ticketbleed().await),
        ("ROBOT", scanner.test_robot().await),
        ("BREACH", scanner.test_breach().await),
        ("SWEET32", scanner.test_sweet32().await),
        ("FREAK", scanner.test_freak().await),
        ("Logjam", scanner.test_logjam().await),
        ("Opossum", scanner.test_opossum().await),
        ("GREASE", scanner.test_grease().await),
    ] {
        let result = result.unwrap_or_else(|error| panic!("{name} probe failed: {error}"));
        assert!(
            !result.vulnerable,
            "unreachable service must not be reported vulnerable for {name}: {}",
            result.details
        );
    }

    for result in scanner.test_poodle_variants().await.unwrap() {
        assert!(
            !result.vulnerable,
            "unreachable service must not be reported vulnerable for {:?}",
            result.vuln_type
        );
    }
}

/// One refused connect settles the export check of a closed port: the
/// cipher enumeration (hundreds of probes, each about 2 s on Windows) is not
/// run, and the result is the same no-evidence verdict.
#[tokio::test]
async fn export_check_of_a_closed_port_skips_the_enumeration() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let target = Target::with_ips(
        "localhost".to_string(),
        port,
        vec!["127.0.0.1".parse().unwrap()],
    )
    .unwrap();
    let (logs, guard) = crate::test_tracing::capture_json_logs();

    let result = super::VulnerabilityScanner::new(target)
        .test_export_ciphers()
        .await
        .expect("a closed port should give an export verdict");

    drop(guard);
    assert!(!result.vulnerable);
    assert!(result.inconclusive, "{}", result.details);
    let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
    let events: Vec<serde_json::Value> = logs
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    let skipped = events
        .iter()
        .find(|event| {
            event["fields"]["event_name"] == "vulnerability.cipher_enumeration.target_refused_tcp"
        })
        .unwrap_or_else(|| panic!("the skipped enumeration should be logged: {logs}"));
    assert_eq!(skipped["level"], "DEBUG", "{skipped}");
    assert_eq!(
        skipped["fields"]["outcome"], "no_cipher_evidence",
        "{skipped}"
    );
    assert!(
        !events
            .iter()
            .any(|event| event["fields"]["event_name"] == "cipher_test.enumeration_incomplete"),
        "no enumeration should run: {logs}"
    );
}

/// A target that accepts TCP gets the full enumeration, and a server that
/// refuses every hello with a handshake_failure alert offers no export suite.
#[tokio::test]
async fn export_check_of_a_server_refusing_every_suite_is_not_vulnerable() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                if socket.read(&mut buf).await.is_ok() {
                    let _ = socket
                        .write_all(&[0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x28])
                        .await;
                }
            });
        }
    });
    let target = Target::with_ips(
        "localhost".to_string(),
        port,
        vec!["127.0.0.1".parse().unwrap()],
    )
    .unwrap();

    let result = super::VulnerabilityScanner::new(target)
        .test_export_ciphers()
        .await
        .expect("a refusing server should give an export verdict");

    server.abort();
    assert!(!result.vulnerable, "{}", result.details);
}

#[tokio::test]
async fn test_tls_fallback_result_carries_no_cve() {
    // CVE-2014-8730 is POODLE TLS (F5/A10 padding checks), not a missing
    // TLS_FALLBACK_SCSV, which has no CVE.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let target = Target::with_ips(
        "localhost".to_string(),
        port,
        vec!["127.0.0.1".parse().unwrap()],
    )
    .unwrap();

    let result = super::VulnerabilityScanner::new(target)
        .test_tls_fallback()
        .await
        .unwrap();

    assert_eq!(result.cve, None);
    assert_eq!(result.cwe.as_deref(), Some("CWE-757"));
}

#[test]
fn evaluate_beast_with_tls10_cbc_ciphers() {
    let ciphers = vec![make_cipher("AES128-CBC", 128, false)];
    let summary = summary_with_ciphers(Protocol::TLS10, ciphers, CipherCounts::default());
    let result = super::super::cipher_checks::evaluate_beast(Some(&summary), None, &[]);
    assert!(result.vulnerable);
    assert_eq!(result.severity, Severity::Medium);
    assert!(result.details.contains("TLS 1.0"));
    assert!(result.details.contains("CBC"));
}

#[test]
fn evaluate_beast_reads_cbc_from_cipher_names() {
    let mut cipher = make_cipher("AES(128)", 128, false);
    cipher.openssl_name = "AES128-SHA".to_string();
    cipher.iana_name = "TLS_RSA_WITH_AES_128_CBC_SHA".to_string();
    let summary = summary_with_ciphers(Protocol::TLS10, vec![cipher], CipherCounts::default());
    let result = super::super::cipher_checks::evaluate_beast(Some(&summary), None, &[]);
    assert!(result.vulnerable);
}

#[test]
fn evaluate_beast_with_ssl3_cbc_ciphers() {
    let ciphers = vec![make_cipher("AES128-CBC", 128, false)];
    let summary = summary_with_ciphers(Protocol::SSLv3, ciphers, CipherCounts::default());
    let result = super::super::cipher_checks::evaluate_beast(None, Some(&summary), &[]);
    assert!(result.vulnerable);
    assert!(result.details.contains("SSL 3.0"));
}

#[test]
fn evaluate_beast_with_both_protocols() {
    let tls10_ciphers = vec![make_cipher("AES128-CBC", 128, false)];
    let tls10_summary =
        summary_with_ciphers(Protocol::TLS10, tls10_ciphers, CipherCounts::default());
    let ssl3_ciphers = vec![make_cipher("AES256-CBC", 256, false)];
    let ssl3_summary = summary_with_ciphers(Protocol::SSLv3, ssl3_ciphers, CipherCounts::default());
    let result = super::super::cipher_checks::evaluate_beast(
        Some(&tls10_summary),
        Some(&ssl3_summary),
        &[Protocol::TLS12],
    );
    assert!(result.vulnerable);
    assert!(result.details.contains("TLS 1.0"));
    assert!(result.details.contains("SSL 3.0"));
    assert_eq!(result.severity, Severity::Low);
}

#[test]
fn evaluate_beast_without_cbc_ciphers() {
    let ciphers = vec![make_cipher("AES128-GCM", 128, false)];
    let summary = summary_with_ciphers(Protocol::TLS10, ciphers, CipherCounts::default());
    let result = super::super::cipher_checks::evaluate_beast(Some(&summary), None, &[]);
    assert!(!result.vulnerable);
}

// --- VulnerabilityResult helper methods ---

#[test]
fn vulnerability_result_status_label_vulnerable() {
    let result = crate::vulnerabilities::VulnerabilityResult {
        vuln_type: VulnerabilityType::Heartbleed,
        vulnerable: true,
        not_executed: false,
        inconclusive: false,
        details: String::new(),
        cve: None,
        cwe: None,
        severity: Severity::Critical,
    };
    assert_eq!(result.status_label(), "Confirmed Vulnerable");
    assert_eq!(result.status_csv_value(), "confirmed_vulnerable");
}

#[test]
fn vulnerability_result_status_label_not_vulnerable() {
    let result = crate::vulnerabilities::VulnerabilityResult {
        vuln_type: VulnerabilityType::Heartbleed,
        vulnerable: false,
        not_executed: false,
        inconclusive: false,
        details: String::new(),
        cve: None,
        cwe: None,
        severity: Severity::Info,
    };
    assert_eq!(result.status_label(), "Not Vulnerable");
    assert_eq!(result.status_csv_value(), "not_vulnerable");
}

#[test]
fn vulnerability_result_status_label_inconclusive() {
    let result = crate::vulnerabilities::VulnerabilityResult {
        vuln_type: VulnerabilityType::ROBOT,
        vulnerable: false,
        not_executed: false,
        inconclusive: true,
        details: String::new(),
        cve: None,
        cwe: None,
        severity: Severity::Info,
    };
    assert_eq!(result.status_label(), "Inconclusive");
    assert_eq!(result.status_csv_value(), "inconclusive");
}

#[test]
fn vulnerability_severity_uses_confirmed_level_only_for_positive_findings() {
    for confirmed in [
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ] {
        assert_eq!(super::vulnerability_severity(true, confirmed), confirmed);
        assert_eq!(
            super::vulnerability_severity(false, confirmed),
            Severity::Info
        );
    }
}

#[test]
fn poodle_ssl_details_cover_supported_inconclusive_and_rejected_probes() {
    assert_eq!(
        super::poodle_ssl_details(true, true),
        "Server supports SSLv3, vulnerable to POODLE attack"
    );
    assert_eq!(
        super::poodle_ssl_details(false, true),
        "POODLE SSL test inconclusive - could not determine SSLv3 support"
    );
    assert_eq!(
        super::poodle_ssl_details(false, false),
        "Server does not support SSLv3"
    );
}

#[test]
fn beast_result_is_inconclusive_only_when_a_clean_verdict_lacks_cipher_evidence() {
    let make_result = |vulnerable| crate::vulnerabilities::VulnerabilityResult {
        vuln_type: VulnerabilityType::BEAST,
        vulnerable,
        not_executed: false,
        inconclusive: false,
        details: "initial result".to_string(),
        cve: None,
        cwe: None,
        severity: Severity::Info,
    };

    let missing = super::apply_beast_cipher_evidence(make_result(false), None, None);
    assert!(missing.inconclusive);
    assert!(missing.details.contains("no successful"));

    let gcm = summary_with_ciphers(
        Protocol::TLS10,
        vec![make_cipher("AES128-GCM", 128, false)],
        CipherCounts::default(),
    );
    let enumerated = super::apply_beast_cipher_evidence(make_result(false), Some(&gcm), None);
    assert!(!enumerated.inconclusive);
    assert_eq!(enumerated.details, "initial result");

    let vulnerable = super::apply_beast_cipher_evidence(make_result(true), None, None);
    assert!(!vulnerable.inconclusive);
    assert_eq!(vulnerable.details, "initial result");
}

#[test]
fn robot_severity_distinguishes_confirmed_weak_oracle_and_clean_results() {
    assert_eq!(super::robot_severity(true, true), Severity::High);
    assert_eq!(super::robot_severity(false, true), Severity::Medium);
    assert_eq!(super::robot_severity(false, false), Severity::Info);
}

#[test]
fn lucky13_severity_distinguishes_confirmed_partial_and_clean_results() {
    assert_eq!(super::lucky13_severity(true, true), Severity::Medium);
    assert_eq!(super::lucky13_severity(false, true), Severity::Low);
    assert_eq!(super::lucky13_severity(false, false), Severity::Info);
}

#[test]
fn grease_details_include_observed_diagnostics_and_empty_fallback() {
    assert_eq!(
        super::grease_details(Vec::new(), Vec::new()),
        "No GREASE issues observed"
    );
    assert_eq!(
        super::grease_details(vec!["detail".to_string()], vec!["issue".to_string()]),
        "detail; issue"
    );
}

/// Scanner aimed at a fresh SNI-capture listener with `--sni-name` set.
async fn sni_override_scanner() -> (
    super::VulnerabilityScanner,
    tokio::task::JoinHandle<Option<String>>,
) {
    use crate::vulnerabilities::test_support::{sni_capture_target, spawn_sni_capture};

    let (addr, captured) = spawn_sni_capture().await;
    let mut scanner = super::VulnerabilityScanner::new(sni_capture_target(addr));
    scanner.sni_hostname = Some("vhost.example.test".to_string());
    (scanner, captured)
}

async fn assert_sni_override_sent(captured: tokio::task::JoinHandle<Option<String>>) {
    assert_eq!(
        captured
            .await
            .expect("capture task should finish")
            .as_deref(),
        Some("vhost.example.test")
    );
}

#[tokio::test]
async fn robot_and_crime_checks_forward_sni_override() {
    let (scanner, captured) = sni_override_scanner().await;
    let robot = scanner.test_robot().await.expect("ROBOT should complete");
    assert_sni_override_sent(captured).await;
    assert!(robot.inconclusive, "unprobed ROBOT must be inconclusive");
    let cves = robot.cve.expect("ROBOT carries its CVE list");
    for cve in [
        "CVE-2017-6168",
        "CVE-2017-17382",
        "CVE-2017-13099",
        "CVE-2017-12373",
        "CVE-2017-13098",
        "CVE-2017-1000385",
        "CVE-2012-5081",
    ] {
        assert!(cves.contains(cve), "ROBOT CVE list misses {cve}: {cves}");
    }

    let (scanner, captured) = sni_override_scanner().await;
    let crime = scanner
        .test_compression()
        .await
        .expect("CRIME should complete");
    assert_sni_override_sent(captured).await;
    assert!(crime.inconclusive, "unprobed CRIME must be inconclusive");
}

#[tokio::test]
async fn lucky13_check_forwards_sni_override() {
    let (scanner, captured) = sni_override_scanner().await;
    let lucky13 = scanner
        .test_lucky13()
        .await
        .expect("Lucky13 should complete");
    assert_sni_override_sent(captured).await;
    assert!(
        lucky13.inconclusive,
        "unprobed Lucky13 must be inconclusive"
    );
}

#[tokio::test]
async fn renegotiation_and_padding_oracle_checks_forward_sni_override() {
    let (scanner, captured) = sni_override_scanner().await;
    let renegotiation = scanner
        .test_renegotiation()
        .await
        .expect("renegotiation should complete");
    assert_sni_override_sent(captured).await;
    assert!(
        renegotiation.iter().all(|r| r.inconclusive),
        "unprobed renegotiation must be inconclusive"
    );

    let (scanner, captured) = sni_override_scanner().await;
    let padding_oracle = scanner
        .test_padding_oracle_2016()
        .await
        .expect("padding oracle should complete");
    assert_sni_override_sent(captured).await;
    assert!(
        padding_oracle.inconclusive,
        "unprobed padding oracle must be inconclusive"
    );
}

#[tokio::test]
async fn opossum_on_starttls_target_is_untested_and_cites_the_real_cve() {
    let (mut scanner, _captured) = sni_override_scanner().await;
    scanner.starttls = Some(crate::starttls::StarttlsProtocol::SMTP);
    let opossum = scanner
        .test_opossum()
        .await
        .expect("Opossum should complete");
    assert!(opossum.inconclusive && !opossum.vulnerable);
    assert_eq!(opossum.cve.as_deref(), Some("CVE-2025-49812"));
}

#[tokio::test]
async fn early_data_check_forwards_sni_override() {
    let (scanner, captured) = sni_override_scanner().await;
    let early_data = scanner
        .test_early_data()
        .await
        .expect("early data should complete");
    assert_sni_override_sent(captured).await;
    assert!(
        early_data.inconclusive,
        "unprobed 0-RTT must be inconclusive"
    );
}

#[tokio::test]
async fn ccs_and_ticketbleed_checks_forward_sni_override() {
    let (scanner, captured) = sni_override_scanner().await;
    let ccs = scanner.test_ccs().await.expect("CCS should complete");
    assert_sni_override_sent(captured).await;
    assert!(ccs.inconclusive, "unprobed CCS must be inconclusive");

    let (scanner, captured) = sni_override_scanner().await;
    let ticketbleed = scanner
        .test_ticketbleed()
        .await
        .expect("Ticketbleed should complete");
    assert_sni_override_sent(captured).await;
    assert!(
        ticketbleed.inconclusive,
        "unprobed Ticketbleed must be inconclusive"
    );
}

#[tokio::test]
async fn grease_check_negotiates_starttls_before_its_probes() {
    use crate::vulnerabilities::test_support::{
        sni_capture_target, spawn_smtp_starttls_sni_capture,
    };

    let (addr, captured) = spawn_smtp_starttls_sni_capture().await;
    let mut scanner = super::VulnerabilityScanner::new(sni_capture_target(addr));
    scanner.starttls = Some(crate::starttls::StarttlsProtocol::SMTP);
    let grease = scanner.test_grease().await.expect("GREASE should complete");
    assert_eq!(
        captured
            .await
            .expect("capture task should finish")
            .as_deref(),
        Some("localhost"),
        "GREASE must send its ClientHello after SMTP STARTTLS"
    );
    assert!(
        grease.inconclusive,
        "an unfinished GREASE probe is inconclusive"
    );
}

#[tokio::test]
async fn starttls_injection_check_uses_the_scan_starttls_protocol() {
    let target = Target {
        hostname: "localhost".to_string(),
        port: 2525,
        ip_addresses: Vec::new(),
    };
    let mut scanner = super::VulnerabilityScanner::new(target);
    scanner.starttls = Some(crate::starttls::StarttlsProtocol::SMTP);
    let result = scanner
        .test_starttls_injection()
        .await
        .expect("STARTTLS injection should complete");
    assert!(result.inconclusive, "{}", result.details);
    assert!(result.details.contains("SMTP"), "{}", result.details);
}

#[tokio::test]
async fn winshock_check_forwards_sni_override_and_never_claims_vulnerable() {
    let (scanner, captured) = sni_override_scanner().await;
    let winshock = scanner
        .test_winshock()
        .await
        .expect("Winshock should complete");
    assert_sni_override_sent(captured).await;
    assert!(!winshock.vulnerable);
    assert!(
        winshock.inconclusive,
        "unprobed Winshock must be inconclusive"
    );
    assert_eq!(winshock.vuln_type, VulnerabilityType::Winshock);
    assert_eq!(winshock.cve.as_deref(), Some("CVE-2014-6321"));
    assert_eq!(winshock.severity, Severity::Info);
}

#[tokio::test]
async fn winshock_check_negotiates_starttls_before_its_probes() {
    use crate::vulnerabilities::test_support::{
        sni_capture_target, spawn_smtp_starttls_sni_capture,
    };

    let (addr, captured) = spawn_smtp_starttls_sni_capture().await;
    let mut scanner = super::VulnerabilityScanner::new(sni_capture_target(addr));
    scanner.starttls = Some(crate::starttls::StarttlsProtocol::SMTP);
    let winshock = scanner
        .test_winshock()
        .await
        .expect("Winshock should complete");
    assert_eq!(
        captured
            .await
            .expect("capture task should finish")
            .as_deref(),
        Some("localhost"),
        "Winshock must send its ClientHello after SMTP STARTTLS"
    );
    assert!(winshock.inconclusive, "{}", winshock.details);
}
