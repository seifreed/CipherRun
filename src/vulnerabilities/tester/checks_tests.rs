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
        server_preference: Vec::new(),
        preferred_cipher: None,
        counts,
        avg_handshake_time_ms: None,
    }
}

// --- test_drown ---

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
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (socket, _) =
                tokio::time::timeout(std::time::Duration::from_secs(3), listener.accept())
                    .await
                    .expect("scanner should make an SSLv3 probe and a TCP check")
                    .expect("listener should accept scanner connection");
            drop(socket);
        }
    });
    let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()]).unwrap();

    let result = super::VulnerabilityScanner::new(target)
        .test_poodle_ssl()
        .await
        .unwrap();

    server.await.unwrap();
    assert!(!result.vulnerable);
    assert!(!result.inconclusive);
    assert_eq!(result.severity, Severity::Info);
    assert_eq!(result.details, "Server does not support SSLv3");
}

#[tokio::test]
async fn test_target_accepts_tcp_all_ips_uses_any_reachable_ip() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = listener.accept().await;
    });

    let target = Target::with_ips(
        "localhost".to_string(),
        addr.port(),
        vec!["127.0.0.2".parse().unwrap(), addr.ip()],
    )
    .unwrap();

    let mut scanner = super::VulnerabilityScanner::new(target);
    scanner.test_all_ips = true;

    assert!(scanner.target_accepts_tcp().await.unwrap());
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
    let result = scanner.test_renegotiation().await.unwrap();
    assert!(!result.vulnerable);
    assert!(
        result.inconclusive,
        "inactive target must not be reported as a clean renegotiation pass: {}",
        result.details
    );
    assert!(result.details.to_ascii_lowercase().contains("unclear"));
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
    let result = super::super::cipher_checks::evaluate_beast(None, None);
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
    let server = tokio::spawn(async move {
        for _ in 0..3 {
            let (socket, _) =
                tokio::time::timeout(std::time::Duration::from_secs(3), listener.accept())
                    .await
                    .expect("scanner should make both protocol probes and a TCP check")
                    .expect("listener should accept scanner connection");
            drop(socket);
        }
    });
    let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()]).unwrap();

    let result = super::VulnerabilityScanner::new(target)
        .test_beast()
        .await
        .unwrap();

    server.await.unwrap();
    assert!(!result.vulnerable);
    assert!(!result.inconclusive);
    assert!(
        result
            .details
            .contains("does not support TLS 1.0 or SSL 3.0")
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

#[test]
fn evaluate_beast_with_tls10_cbc_ciphers() {
    let ciphers = vec![make_cipher("AES128-CBC", 128, false)];
    let summary = summary_with_ciphers(Protocol::TLS10, ciphers, CipherCounts::default());
    let result = super::super::cipher_checks::evaluate_beast(Some(&summary), None);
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
    let result = super::super::cipher_checks::evaluate_beast(Some(&summary), None);
    assert!(result.vulnerable);
}

#[test]
fn evaluate_beast_with_ssl3_cbc_ciphers() {
    let ciphers = vec![make_cipher("AES128-CBC", 128, false)];
    let summary = summary_with_ciphers(Protocol::SSLv3, ciphers, CipherCounts::default());
    let result = super::super::cipher_checks::evaluate_beast(None, Some(&summary));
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
    let result =
        super::super::cipher_checks::evaluate_beast(Some(&tls10_summary), Some(&ssl3_summary));
    assert!(result.vulnerable);
    assert!(result.details.contains("TLS 1.0"));
    assert!(result.details.contains("SSL 3.0"));
}

#[test]
fn evaluate_beast_without_cbc_ciphers() {
    let ciphers = vec![make_cipher("AES128-GCM", 128, false)];
    let summary = summary_with_ciphers(Protocol::TLS10, ciphers, CipherCounts::default());
    let result = super::super::cipher_checks::evaluate_beast(Some(&summary), None);
    assert!(!result.vulnerable);
}

// --- VulnerabilityResult helper methods ---

#[test]
fn vulnerability_result_status_label_vulnerable() {
    let result = crate::vulnerabilities::VulnerabilityResult {
        vuln_type: VulnerabilityType::Heartbleed,
        vulnerable: true,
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
        inconclusive: true,
        details: String::new(),
        cve: None,
        cwe: None,
        severity: Severity::Info,
    };
    assert_eq!(result.status_label(), "Inconclusive");
    assert_eq!(result.status_csv_value(), "inconclusive");
}
