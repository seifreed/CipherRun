use super::*;
use crate::constants::{CONTENT_TYPE_APPLICATION_DATA, VERSION_TLS_1_2};
use crate::utils::test_support::example_com_loopback_target;
use std::sync::Arc;

struct ScriptedProbeBackend {
    ssl3_supported: Option<bool>,
    cbc_connection: Option<bool>,
    cbc_supported: Option<bool>,
    abnormal_zero_length_response: bool,
    fail_probes: bool,
}

#[async_trait::async_trait]
impl network_probes::ProbeBackend for ScriptedProbeBackend {
    async fn ssl3_supported(
        &self,
        _target: &Target,
        _options: network_probes::ProbeOptions<'_>,
    ) -> Result<Option<bool>> {
        Ok(self.ssl3_supported)
    }

    async fn cbc_connection_outcome(
        &self,
        _target: &Target,
        _options: network_probes::ProbeOptions<'_>,
    ) -> Result<Option<bool>> {
        Ok(self.cbc_connection)
    }

    async fn supports_cbc_ciphers(
        &self,
        _target: &Target,
        _options: network_probes::ProbeOptions<'_>,
    ) -> Result<Option<bool>> {
        Ok(self.cbc_supported)
    }

    async fn send_malformed_record(
        &self,
        _target: &Target,
        record_type: MalformedRecordType,
        _options: network_probes::ProbeOptions<'_>,
    ) -> Result<ServerResponse> {
        if self.fail_probes {
            return Err(crate::TlsError::InvalidInput {
                message: "scripted probe failure".to_string(),
            });
        }
        Ok(ServerResponse {
            alert_type: match record_type {
                MalformedRecordType::InvalidPaddingInvalidMac => None,
                MalformedRecordType::InvalidPaddingValidMac
                | MalformedRecordType::ValidPaddingInvalidMac => Some(20),
                MalformedRecordType::ZeroLengthFragment => None,
            },
            response_time_ms: 1.0,
            shows_differential_behavior: self.abnormal_zero_length_response
                && matches!(record_type, MalformedRecordType::ZeroLengthFragment),
            connection_accepted: !(self.abnormal_zero_length_response
                && matches!(record_type, MalformedRecordType::ZeroLengthFragment)),
        })
    }

    async fn measure_response_time(
        &self,
        _target: &Target,
        record_type: MalformedRecordType,
        _options: network_probes::ProbeOptions<'_>,
    ) -> Result<f64> {
        if self.fail_probes {
            return Err(crate::TlsError::InvalidInput {
                message: "scripted timing failure".to_string(),
            });
        }
        Ok(match record_type {
            MalformedRecordType::ValidPaddingInvalidMac => 100.0,
            _ => 1.0,
        })
    }
}

fn scripted_tester(
    target: &Target,
    ssl3_supported: Option<bool>,
    cbc_connection: Option<bool>,
    cbc_supported: Option<bool>,
) -> PoodleTester<'_> {
    PoodleTester::new(target).with_probe_backend(Arc::new(ScriptedProbeBackend {
        ssl3_supported,
        cbc_connection,
        cbc_supported,
        abnormal_zero_length_response: false,
        fail_probes: false,
    }))
}

fn server_responses(
    connection_accepted: bool,
    alert_type: Option<u8>,
    response_times_ms: &[f64],
    shows_differential_behavior: bool,
) -> Vec<ServerResponse> {
    response_times_ms
        .iter()
        .map(|&response_time_ms| ServerResponse {
            connection_accepted,
            alert_type,
            response_time_ms,
            shows_differential_behavior,
        })
        .collect()
}

fn timing_samples(samples: &[f64]) -> TimingSampleSet {
    let mut set = TimingSampleSet::with_capacity(samples.len());
    for sample in samples {
        set.push(*sample);
    }
    set
}

#[test]
fn test_poodle_variant_names() {
    assert_eq!(PoodleVariant::SslV3.name(), "POODLE (SSLv3)");
    assert_eq!(PoodleVariant::Tls.name(), "POODLE (TLS)");
    assert_eq!(PoodleVariant::ZombiePoodle.name(), "Zombie POODLE");
    assert_eq!(PoodleVariant::GoldenDoodle.name(), "GOLDENDOODLE");
    assert_eq!(PoodleVariant::SleepingPoodle.name(), "Sleeping POODLE");
    assert_eq!(PoodleVariant::OpenSsl0Length.name(), "OpenSSL 0-Length");
}

#[test]
fn test_poodle_variant_cves() {
    assert_eq!(PoodleVariant::SslV3.cve(), "CVE-2014-3566");
    assert_eq!(PoodleVariant::Tls.cve(), "CVE-2014-8730");
    assert_eq!(PoodleVariant::ZombiePoodle.cve(), "CVE-2019-5592");
    assert_eq!(PoodleVariant::GoldenDoodle.cve(), "CVE-2019-5592");
    assert_eq!(PoodleVariant::SleepingPoodle.cve(), "CVE-2019-5592");
    assert_eq!(PoodleVariant::OpenSsl0Length.cve(), "CVE-2019-1559");
}

#[test]
fn test_poodle_variant_descriptions() {
    assert!(PoodleVariant::SslV3.description().contains("SSL 3.0"));
    assert!(PoodleVariant::Tls.description().contains("TLS"));
    assert!(
        PoodleVariant::OpenSsl0Length
            .description()
            .contains("Zero-length")
    );
}

#[test]
fn test_variant_result_structure() {
    let timing_data = TimingData {
        valid_padding_avg_ms: 15.5,
        invalid_padding_avg_ms: 10.2,
        valid_padding_median_ms: 15.0,
        invalid_padding_median_ms: 10.0,
        valid_padding_p95_ms: 16.0,
        invalid_padding_p95_ms: 11.0,
        timing_difference_ms: 5.3,
        timing_difference_confidence_interval_95_ms: (4.1, 6.5),
        samples_collected: 10,
    };

    let result = PoodleVariantResult {
        variant: PoodleVariant::SleepingPoodle,
        vulnerable: true,
        inconclusive: false,
        details: "Timing oracle detected".to_string(),
        timing_data: Some(timing_data),
    };

    assert!(result.vulnerable);
    assert_eq!(result.variant, PoodleVariant::SleepingPoodle);
    assert!(result.timing_data.is_some());

    let timing = result.timing_data.expect("test assertion should succeed");
    assert_eq!(timing.samples_collected, 10);
    assert_eq!(timing.timing_difference_ms, 5.3);
}

#[test]
fn test_variant_result_without_timing_data() {
    let result = PoodleVariantResult {
        variant: PoodleVariant::Tls,
        vulnerable: false,
        inconclusive: false,
        details: "No timing data".to_string(),
        timing_data: None,
    };

    assert!(!result.vulnerable);
    assert!(result.timing_data.is_none());
}

#[test]
fn test_ssl3_variant_result_inconclusive() {
    let result = super::PoodleTester::ssl3_variant_result(None);
    assert!(result.inconclusive);
    assert!(!result.vulnerable);
    assert!(result.details.contains("inconclusive"));
}

#[test]
fn test_ssl3_and_tls_variant_results_cover_each_outcome() {
    let supported = PoodleTester::ssl3_variant_result(Some(true));
    assert!(supported.vulnerable);
    assert!(!supported.inconclusive);

    let unsupported = PoodleTester::ssl3_variant_result(Some(false));
    assert!(!unsupported.vulnerable);
    assert!(!unsupported.inconclusive);

    for (outcome, vulnerable, inconclusive) in [
        (Some(true), true, false),
        (Some(false), false, false),
        (None, false, true),
    ] {
        let result = PoodleTester::tls_variant_result(outcome);
        assert_eq!(result.vulnerable, vulnerable);
        assert_eq!(result.inconclusive, inconclusive);
    }
}

#[test]
fn test_cbc_probe_inconclusive_result() {
    let result = PoodleTester::cbc_inconclusive_result(PoodleVariant::GoldenDoodle);

    assert!(!result.vulnerable);
    assert!(result.inconclusive);
    assert!(result.details.contains("inconclusive"));
}

#[test]
fn test_cbc_probe_not_supported_result() {
    let result = PoodleTester::cbc_not_supported_result(PoodleVariant::GoldenDoodle);

    assert!(!result.vulnerable);
    assert!(!result.inconclusive);
    assert_eq!(result.details, "CBC ciphers not supported - not vulnerable");
}

#[test]
fn response_oracle_result_covers_vulnerable_safe_and_insufficient_samples() {
    let vulnerable_a = server_responses(true, Some(20), &[5.0, 5.0, 5.0], true);
    let vulnerable_b = server_responses(true, None, &[5.0, 5.0, 5.0], false);
    let vulnerable = PoodleTester::response_oracle_result(
        PoodleVariant::ZombiePoodle,
        &vulnerable_a,
        &vulnerable_b,
        "oracle detected",
        "no oracle",
    );
    assert!(vulnerable.vulnerable);
    assert!(!vulnerable.inconclusive);
    assert!(vulnerable.details.contains("oracle detected"));

    let insufficient = PoodleTester::response_oracle_result(
        PoodleVariant::GoldenDoodle,
        &vulnerable_a[..2],
        &vulnerable_b[..2],
        "oracle detected",
        "no oracle",
    );
    assert!(!insufficient.vulnerable);
    assert!(insufficient.inconclusive);
    assert!(insufficient.details.contains("insufficient probe samples"));

    let same_a = server_responses(true, Some(20), &[5.0, 5.0, 5.0], true);
    let same_b = server_responses(true, Some(20), &[5.0, 5.0, 5.0], true);
    let safe = PoodleTester::response_oracle_result(
        PoodleVariant::GoldenDoodle,
        &same_a,
        &same_b,
        "oracle detected",
        "no oracle",
    );
    assert!(!safe.vulnerable);
    assert!(!safe.inconclusive);
    assert_eq!(safe.details, "no oracle");
}

#[test]
fn sleeping_poodle_analysis_covers_collection_and_statistical_outcomes() {
    let empty = TimingSampleSet::with_capacity(0);
    let sparse = timing_samples(&[10.0, 11.0]);
    let no_samples = PoodleTester::sleeping_poodle_result(&empty, &sparse);
    assert!(no_samples.inconclusive);
    assert!(
        no_samples
            .details
            .contains("could not collect timing samples")
    );

    let insufficient = PoodleTester::sleeping_poodle_result(&sparse, &sparse);
    assert!(insufficient.inconclusive);
    assert!(insufficient.details.contains("insufficient timing samples"));

    let low_variance = timing_samples(&[10.0; 10]);
    let slightly_slower = timing_samples(&[11.0; 10]);
    let below_threshold = PoodleTester::sleeping_poodle_result(&low_variance, &slightly_slower);
    assert!(below_threshold.details.contains("below threshold"));
    assert_eq!(
        below_threshold
            .timing_data
            .as_ref()
            .expect("sufficient samples should include statistics")
            .samples_collected,
        10
    );

    let valid_oracle = timing_samples(&[
        95.0, 105.0, 95.0, 105.0, 95.0, 105.0, 95.0, 105.0, 95.0, 105.0,
    ]);
    let invalid_oracle = timing_samples(&[9.0, 11.0, 9.0, 11.0, 9.0, 11.0, 9.0, 11.0, 9.0, 11.0]);
    let suspected = PoodleTester::sleeping_poodle_result(&valid_oracle, &invalid_oracle);
    assert!(!suspected.vulnerable);
    assert!(suspected.inconclusive);
    assert!(suspected.details.contains("Suspected Sleeping POODLE"));

    let uncertain = timing_samples(&[1.0, 300.0, 1.0, 300.0, 1.0, 300.0, 1.0, 300.0, 1.0, 300.0]);
    let steady = timing_samples(&[10.0; 10]);
    let unreliable = PoodleTester::sleeping_poodle_result(&uncertain, &steady);
    assert!(unreliable.inconclusive);
    assert!(unreliable.details.contains("measurement unreliable"));

    let variable_valid = timing_samples(&[
        80.0, 120.0, 80.0, 120.0, 80.0, 120.0, 80.0, 120.0, 80.0, 120.0,
    ]);
    let variable_invalid = timing_samples(&[
        60.0, 100.0, 60.0, 100.0, 60.0, 100.0, 60.0, 100.0, 60.0, 100.0,
    ]);
    let not_significant = PoodleTester::sleeping_poodle_result(&variable_valid, &variable_invalid);
    assert!(!not_significant.inconclusive);
    assert!(
        not_significant
            .details
            .contains("not statistically significant")
    );
}

/// Regression: the 0-Length check was gated on SSL 3.0 (the scope of
/// CVE-2011-4576), so a TLS-only CBC server was reported not vulnerable to
/// CVE-2019-1559, which affects TLS 1.0-1.2 CBC suites.
#[tokio::test(start_paused = true)]
async fn test_openssl_zero_length_is_gated_on_tls_cbc_not_ssl3() {
    let target = example_com_loopback_target(443);

    let tls_only_cbc = scripted_tester(&target, Some(false), Some(true), Some(true))
        .test_openssl_0length(&target)
        .await
        .unwrap();
    assert_eq!(tls_only_cbc.variant, PoodleVariant::OpenSsl0Length);
    assert!(tls_only_cbc.inconclusive && !tls_only_cbc.vulnerable);
    assert!(tls_only_cbc.details.contains("CVE-2019-1559"));

    let no_cbc = scripted_tester(&target, Some(true), Some(false), Some(false))
        .test_openssl_0length(&target)
        .await
        .unwrap();
    assert!(!no_cbc.inconclusive && !no_cbc.vulnerable);
}

#[tokio::test(start_paused = true)]
async fn test_all_variants_exercises_deterministic_response_and_timing_probes() {
    let target = example_com_loopback_target(443);
    let tester = scripted_tester(&target, Some(true), Some(true), Some(true));

    let result = tester
        .test_all_variants()
        .await
        .expect("scripted probes should complete");

    assert_eq!(result.variants.len(), 6);
    assert_eq!(result.ssl3_supported, Some(true));
    assert_eq!(result.tls_poodle, Some(true));
    assert!(
        result.variants[2].vulnerable,
        "Zombie POODLE should detect the scripted alert oracle"
    );
    assert!(
        result.variants[3].vulnerable,
        "GOLDENDOODLE should detect the scripted alert oracle"
    );
    assert!(
        result.variants[4].inconclusive,
        "remote timing evidence must remain inconclusive"
    );
    assert!(
        result.variants[5].inconclusive,
        "the zero-length probe cannot confirm memory disclosure"
    );
}

#[tokio::test(start_paused = true)]
async fn test_basic_tls_poodle_path_and_zero_length_anomalies() {
    let target = example_com_loopback_target(443);
    let tester = scripted_tester(&target, Some(true), Some(true), Some(true));
    let basic_result = tester
        .test()
        .await
        .expect("scripted basic test should pass");
    assert_eq!(basic_result.tls_poodle, Some(true));

    let anomaly_tester =
        PoodleTester::new(&target).with_probe_backend(Arc::new(ScriptedProbeBackend {
            ssl3_supported: Some(true),
            cbc_connection: Some(true),
            cbc_supported: Some(true),
            abnormal_zero_length_response: true,
            fail_probes: false,
        }));
    let zero_length = anomaly_tester
        .test_openssl_0length(&target)
        .await
        .expect("abnormal zero-length responses should be classified");
    assert!(zero_length.inconclusive);
    assert!(
        zero_length
            .details
            .contains("3/3 probes saw an abnormal reaction")
    );
}

#[tokio::test]
async fn test_variant_probe_outcomes_cover_unsupported_and_inconclusive_cbc() {
    let target = example_com_loopback_target(443);

    for cbc_supported in [Some(false), None] {
        let tester = scripted_tester(&target, Some(false), Some(false), cbc_supported);
        let response_oracle = tester
            .test_zombie_poodle(&target)
            .await
            .expect("CBC outcome should be returned");
        assert!(!response_oracle.vulnerable);
        assert_eq!(response_oracle.inconclusive, cbc_supported.is_none());

        let timing_oracle = tester
            .test_sleeping_poodle(&target)
            .await
            .expect("CBC outcome should be returned");
        assert!(!timing_oracle.vulnerable);
        assert_eq!(timing_oracle.inconclusive, cbc_supported.is_none());

        let zero_length = tester
            .test_openssl_0length(&target)
            .await
            .expect("CBC outcome should be returned");
        assert!(!zero_length.vulnerable);
        assert_eq!(zero_length.inconclusive, cbc_supported.is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn failed_individual_probes_leave_response_and_timing_checks_inconclusive() {
    let target = example_com_loopback_target(443);
    let tester = PoodleTester::new(&target).with_probe_backend(Arc::new(ScriptedProbeBackend {
        ssl3_supported: Some(true),
        cbc_connection: Some(true),
        cbc_supported: Some(true),
        abnormal_zero_length_response: false,
        fail_probes: true,
    }));

    let response_oracle = tester
        .test_zombie_poodle(&target)
        .await
        .expect("individual response-probe failures are tolerated");
    assert!(response_oracle.inconclusive);

    let timing_oracle = tester
        .test_sleeping_poodle(&target)
        .await
        .expect("individual timing-probe failures are tolerated");
    assert!(timing_oracle.inconclusive);
}

#[test]
fn test_malformed_record_building() {
    let target = example_com_loopback_target(443);

    let _tester = PoodleTester::new(&target);

    // Test invalid padding valid MAC record
    let record = record_builder::build_record_invalid_padding_valid_mac();
    assert_eq!(record[0], CONTENT_TYPE_APPLICATION_DATA);
    assert_eq!(record[1], (VERSION_TLS_1_2 >> 8) as u8);
    assert_eq!(record[2], (VERSION_TLS_1_2 & 0xff) as u8);
    assert!(record.len() > 48);

    // Verify padding is invalid (inconsistent bytes)
    let padding = &record[record.len() - 7..];
    let first = padding[0];
    assert!(
        padding.iter().any(|&b| b != first),
        "Padding should be inconsistent"
    );

    // Test valid padding invalid MAC record
    let record = record_builder::build_record_valid_padding_invalid_mac();
    assert_eq!(record[0], CONTENT_TYPE_APPLICATION_DATA);

    // Verify padding is valid (all bytes same)
    let padding = &record[record.len() - 7..];
    assert!(padding.iter().all(|&b| b == 0x06), "Padding should be 0x06");

    // Test zero-length record
    let record = record_builder::build_zero_length_record();
    assert_eq!(record.len(), 5);
    assert_eq!(record[3], 0x00);
    assert_eq!(record[4], 0x00);
}

#[test]
fn test_with_starttls_sets_hostname_and_mode() {
    let target = example_com_loopback_target(443);

    let tester = PoodleTester::new(&target).with_starttls(
        Some(crate::starttls::StarttlsProtocol::XMPP),
        Some("xmpp.example.com".to_string()),
        true,
    );

    assert_eq!(
        tester.starttls,
        Some(crate::starttls::StarttlsProtocol::XMPP)
    );
    assert_eq!(
        tester.starttls_hostname.as_deref(),
        Some("xmpp.example.com")
    );
    assert!(tester.starttls_server_mode);
}

#[test]
fn test_client_hello_cbc_structure() {
    let hello = record_builder::build_client_hello_cbc(None).expect("CBC ClientHello should build");

    // Verify TLS record header
    assert_eq!(hello[0], 0x16); // Handshake
    assert_eq!(hello[1], 0x03); // TLS 1.2 record layer
    assert_eq!(hello[2], 0x01); // TLS 1.0 record layer (standard)

    // Verify handshake type
    assert_eq!(hello[5], 0x01); // ClientHello

    // Verify TLS version in handshake (TLS 1.2)
    assert_eq!(hello[9], 0x03);
    assert_eq!(hello[10], 0x03);

    // Verify cipher suites present
    assert!(hello.len() > 50, "ClientHello should contain cipher suites");
}

#[test]
fn test_build_record_invalid_padding_invalid_mac() {
    let record = record_builder::build_record_invalid_padding_invalid_mac();

    assert_eq!(record[0], CONTENT_TYPE_APPLICATION_DATA);
    let padding = &record[record.len() - 7..];
    let first = padding[0];
    assert!(padding.iter().any(|&b| b != first));
}

#[test]
fn test_build_malformed_record_dispatch() {
    let a = record_builder::build_malformed_record(MalformedRecordType::InvalidPaddingValidMac);
    let b = record_builder::build_malformed_record(MalformedRecordType::ValidPaddingInvalidMac);
    let c = record_builder::build_malformed_record(MalformedRecordType::InvalidPaddingInvalidMac);
    let d = record_builder::build_malformed_record(MalformedRecordType::ZeroLengthFragment);

    assert!(a.len() > d.len());
    assert!(b.len() > d.len());
    assert!(c.len() > d.len());
    assert_eq!(d.len(), 5);
}

#[test]
fn test_detect_response_oracle_alert_difference() {
    // A genuine oracle: both record types reliably alert, but with a
    // consistently different alert type across all samples.
    let responses_a = server_responses(true, Some(20), &[5.0, 5.0, 5.0], true);
    let responses_b = server_responses(true, Some(40), &[5.0, 5.0, 5.0], true);

    assert!(oracle_detection::detect_response_oracle(
        &responses_a,
        &responses_b
    ));
}

#[test]
fn test_detect_response_oracle_timing_difference() {
    let responses_a = server_responses(true, None, &[1.0, 1.5, 1.2], false);
    // Stricter threshold (>3*stddev + 50ms): use a clearly large, low-variance
    // timing gap that survives the jitter guard.
    let responses_b = server_responses(true, None, &[150.0, 152.0, 151.0], false);

    assert!(oracle_detection::detect_response_oracle(
        &responses_a,
        &responses_b
    ));
}

#[test]
fn test_build_malformed_record_selector() {
    let record = record_builder::build_malformed_record(MalformedRecordType::ZeroLengthFragment);
    assert_eq!(record.len(), 5);
    assert_eq!(record[0], CONTENT_TYPE_APPLICATION_DATA);
}

#[test]
fn test_detect_response_oracle_no_difference() {
    let responses_a = server_responses(false, Some(40), &[5.0, 6.0], false);
    let responses_b = server_responses(false, Some(40), &[5.5, 5.2], false);

    assert!(!oracle_detection::detect_response_oracle(
        &responses_a,
        &responses_b
    ));
    assert!(!oracle_detection::detect_response_oracle(&[], &responses_b));
}

#[test]
fn test_record_construction_variants() {
    let valid = record_builder::build_record_valid_padding_invalid_mac();
    assert_eq!(valid[0], CONTENT_TYPE_APPLICATION_DATA);
    assert_eq!(valid.len(), 60);
    assert!(valid[valid.len() - 7..].iter().all(|&b| b == 0x06));

    let invalid = record_builder::build_record_invalid_padding_invalid_mac();
    assert_eq!(invalid[0], CONTENT_TYPE_APPLICATION_DATA);
    assert_eq!(invalid.len(), 60);
    let unique_padding: std::collections::HashSet<u8> =
        invalid[invalid.len() - 7..].iter().copied().collect();
    assert!(unique_padding.len() > 1);

    let zero = record_builder::build_zero_length_record();
    assert_eq!(zero.len(), 5);
    assert_eq!(zero[0], CONTENT_TYPE_APPLICATION_DATA);
}

#[tokio::test]
#[ignore] // Requires network access
async fn test_poodle_ssl3_modern_server() {
    let target = crate::utils::network::Target::parse("www.google.com:443")
        .await
        .expect("test assertion should succeed");
    let tester = PoodleTester::new(&target);

    let result = tester.test().await.expect("test assertion should succeed");

    assert_eq!(result.ssl3_supported, Some(false));
    assert!(!result.vulnerable);
}

#[tokio::test]
#[ignore] // Requires network access and vulnerable server
async fn test_all_variants_modern_server() {
    let target = crate::utils::network::Target::parse("www.google.com:443")
        .await
        .expect("test assertion should succeed");
    let tester = PoodleTester::new(&target);

    let result = tester
        .test_all_variants()
        .await
        .expect("test assertion should succeed");

    assert!(!result.vulnerable);
    assert_eq!(result.variants.len(), 6);

    for variant_result in &result.variants {
        println!(
            "{}: {}",
            variant_result.variant.name(),
            variant_result.details
        );
    }
}

#[tokio::test]
async fn test_poodle_inactive_target_is_inconclusive() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);

    let target = crate::utils::network::Target::with_ips(
        "localhost".to_string(),
        port,
        vec!["127.0.0.1".parse().unwrap()],
    )
    .unwrap();
    let tester = PoodleTester::new(&target);
    let result = tester.test().await.expect("test should succeed");

    assert!(!result.vulnerable);
    assert_eq!(result.ssl3_supported, None);
    assert_eq!(result.tls_poodle, None);
    assert!(result.details.contains("inconclusive"), "{result:?}");
}

#[tokio::test]
async fn test_all_poodle_variants_are_inconclusive_for_inactive_target() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener should bind");
    let port = listener
        .local_addr()
        .expect("address should resolve")
        .port();
    drop(listener);
    let target = crate::utils::network::Target::with_ips(
        "localhost".to_string(),
        port,
        vec!["127.0.0.1".parse().unwrap()],
    )
    .unwrap();

    let result = PoodleTester::new(&target)
        .test_all_variants()
        .await
        .expect("variant checks should return diagnostic outcomes");

    assert!(!result.vulnerable);
    assert_eq!(result.variants.len(), 6);
    assert!(result.variants.iter().all(|variant| !variant.vulnerable));
    assert!(result.variants.iter().all(|variant| variant.inconclusive));
}

/// Delegates every probe to the scripted backend registered for the probed
/// target's IP, so multi-IP merging can be exercised deterministically.
struct PerIpProbeBackend(Vec<(std::net::IpAddr, ScriptedProbeBackend)>);

impl PerIpProbeBackend {
    fn backend(&self, target: &Target) -> &ScriptedProbeBackend {
        let ip = target.primary_ip().expect("probed target has an IP");
        &self
            .0
            .iter()
            .find(|(candidate, _)| *candidate == ip)
            .expect("scripted IP")
            .1
    }
}

#[async_trait::async_trait]
impl network_probes::ProbeBackend for PerIpProbeBackend {
    async fn ssl3_supported(
        &self,
        target: &Target,
        options: network_probes::ProbeOptions<'_>,
    ) -> Result<Option<bool>> {
        self.backend(target).ssl3_supported(target, options).await
    }

    async fn cbc_connection_outcome(
        &self,
        target: &Target,
        options: network_probes::ProbeOptions<'_>,
    ) -> Result<Option<bool>> {
        self.backend(target)
            .cbc_connection_outcome(target, options)
            .await
    }

    async fn supports_cbc_ciphers(
        &self,
        target: &Target,
        options: network_probes::ProbeOptions<'_>,
    ) -> Result<Option<bool>> {
        self.backend(target)
            .supports_cbc_ciphers(target, options)
            .await
    }

    async fn send_malformed_record(
        &self,
        target: &Target,
        record_type: MalformedRecordType,
        options: network_probes::ProbeOptions<'_>,
    ) -> Result<ServerResponse> {
        self.backend(target)
            .send_malformed_record(target, record_type, options)
            .await
    }

    async fn measure_response_time(
        &self,
        target: &Target,
        record_type: MalformedRecordType,
        options: network_probes::ProbeOptions<'_>,
    ) -> Result<f64> {
        self.backend(target)
            .measure_response_time(target, record_type, options)
            .await
    }
}

fn scripted_ip(cbc: Option<bool>) -> ScriptedProbeBackend {
    ScriptedProbeBackend {
        ssl3_supported: Some(false),
        cbc_connection: cbc,
        cbc_supported: cbc,
        abnormal_zero_length_response: false,
        fail_probes: false,
    }
}

/// `first` scripts 127.0.0.1 (the first IP), `second` 127.0.0.2.
fn two_ip_tester(
    target: &Target,
    first: ScriptedProbeBackend,
    second: ScriptedProbeBackend,
    test_all_ips: bool,
) -> PoodleTester<'_> {
    PoodleTester::new(target)
        .with_test_all_ips(test_all_ips)
        .with_probe_backend(Arc::new(PerIpProbeBackend(vec![
            (std::net::IpAddr::from([127, 0, 0, 1]), first),
            (std::net::IpAddr::from([127, 0, 0, 2]), second),
        ])))
}

fn first_ip_then_second_target() -> Target {
    Target::with_ips(
        "example.com".to_string(),
        443,
        vec![
            std::net::IpAddr::from([127, 0, 0, 1]),
            std::net::IpAddr::from([127, 0, 0, 2]),
        ],
    )
    .unwrap()
}

#[tokio::test(start_paused = true)]
async fn oracle_probes_reach_a_vulnerable_second_ip_only_with_test_all_ips() {
    let target = first_ip_then_second_target();

    // 127.0.0.1 has no CBC (definitively clean); 127.0.0.2 shows the
    // scripted alert oracle.
    let first_only = two_ip_tester(
        &target,
        scripted_ip(Some(false)),
        scripted_ip(Some(true)),
        false,
    )
    .test_all_variants()
    .await
    .unwrap();
    assert!(!first_only.variants[2].vulnerable);
    assert!(!first_only.variants[2].inconclusive);
    assert_eq!(first_only.tls_poodle, None);

    let all_ips = two_ip_tester(
        &target,
        scripted_ip(Some(false)),
        scripted_ip(Some(true)),
        true,
    )
    .test_all_variants()
    .await
    .unwrap();
    assert!(all_ips.vulnerable);
    assert_eq!(all_ips.tls_poodle, Some(true));
    let zombie = &all_ips.variants[2];
    assert_eq!(zombie.variant, PoodleVariant::ZombiePoodle);
    assert!(zombie.vulnerable);
    assert!(
        zombie.details.starts_with("127.0.0.2: "),
        "{}",
        zombie.details
    );
    assert!(all_ips.variants[3].vulnerable, "GOLDENDOODLE on 127.0.0.2");
}

#[tokio::test(start_paused = true)]
async fn a_definitive_ip_answer_beats_an_unanswered_ip() {
    let target = first_ip_then_second_target();

    let result = two_ip_tester(&target, scripted_ip(None), scripted_ip(Some(false)), true)
        .test_all_variants()
        .await
        .unwrap();
    assert!(!result.vulnerable);
    // Zombie, GOLDENDOODLE and Sleeping POODLE come from 127.0.0.2.
    for variant in &result.variants[2..5] {
        assert!(!variant.vulnerable, "{variant:?}");
        assert!(!variant.inconclusive, "{variant:?}");
        assert!(variant.details.starts_with("127.0.0.2: "), "{variant:?}");
    }

    let unanswered = two_ip_tester(&target, scripted_ip(None), scripted_ip(None), true)
        .test_all_variants()
        .await
        .unwrap();
    assert_eq!(unanswered.tls_poodle, None);
    for variant in &unanswered.variants[2..5] {
        assert!(variant.inconclusive, "{variant:?}");
        assert!(variant.details.starts_with("127.0.0.1: "), "{variant:?}");
    }
}

#[tokio::test]
async fn all_ips_oracle_probes_need_an_address() {
    let target = Target {
        hostname: "example.com".to_string(),
        port: 443,
        ip_addresses: Vec::new(),
    };
    let error = PoodleTester::new(&target)
        .with_test_all_ips(true)
        .with_probe_backend(Arc::new(scripted_ip(Some(false))))
        .test_all_variants()
        .await
        .expect_err("no address to probe");
    assert!(matches!(error, crate::TlsError::NoSocketAddresses));
}

#[test]
fn tls_poodle_merge_prefers_vulnerable_then_any_answer() {
    assert_eq!(merge_tls_poodle([None, Some(true)].into_iter()), Some(true));
    assert_eq!(
        merge_tls_poodle([Some(false), Some(true)].into_iter()),
        Some(true)
    );
    assert_eq!(
        merge_tls_poodle([None, Some(false)].into_iter()),
        Some(false)
    );
    assert_eq!(merge_tls_poodle([None, None].into_iter()), None);
}
