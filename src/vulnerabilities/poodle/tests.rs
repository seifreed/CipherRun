use super::*;
use crate::utils::test_support::example_com_loopback_target;
use std::sync::Arc;

struct ScriptedProbeBackend {
    ssl3_supported: Option<bool>,
    cbc_connection: Option<bool>,
    cbc_supported: Option<bool>,
    script: RecordScript,
    calls: std::sync::atomic::AtomicUsize,
}

/// Scripted reaction to the `call`-th crafted record.
type RecordScript = fn(CraftedRecord, CbcSuites, usize) -> Result<Option<RecordObservation>>;

const ALERT_CLOSE: RecordReaction = RecordReaction {
    alerted: true,
    alert_description: Some(20),
    app_data: false,
    closed: true,
};
const ALERT_OPEN: RecordReaction = RecordReaction {
    alerted: true,
    alert_description: Some(20),
    app_data: false,
    closed: false,
};
const SILENT_CLOSE: RecordReaction = RecordReaction {
    alerted: false,
    alert_description: None,
    app_data: false,
    closed: true,
};

fn observed(reaction: RecordReaction, response_ms: f64) -> Result<Option<RecordObservation>> {
    Ok(Some(RecordObservation {
        reaction,
        response_ms,
    }))
}

/// A patched server: every record rejected with bad_record_mac, connection
/// closed, in 1 ms.
fn identical_reactions(
    _: CraftedRecord,
    _: CbcSuites,
    _: usize,
) -> Result<Option<RecordObservation>> {
    observed(ALERT_CLOSE, 1.0)
}

/// A server leaking padding and MAC validity, and CVE-2019-1559: valid
/// padding leaves the connection open, a valid MAC closes it silently.
fn oracle_reactions(
    record: CraftedRecord,
    _: CbcSuites,
    _: usize,
) -> Result<Option<RecordObservation>> {
    match record {
        CraftedRecord::ZeroLength {
            valid_padding: true,
        }
        | CraftedRecord::Oracle(MalformedRecordType::ValidPaddingOnly) => {
            observed(ALERT_OPEN, 100.0)
        }
        CraftedRecord::Oracle(MalformedRecordType::ValidMacOnly) => observed(SILENT_CLOSE, 1.0),
        _ => observed(ALERT_CLOSE, 1.0),
    }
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

    async fn crafted_record_reaction(
        &self,
        _target: &Target,
        record: CraftedRecord,
        suites: CbcSuites,
        _options: network_probes::ProbeOptions<'_>,
        _window: Duration,
    ) -> Result<Option<RecordObservation>> {
        let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        (self.script)(record, suites, call)
    }
}

/// Run `f` under a DEBUG JSON subscriber and return what it logged.
pub(super) fn capture_logs(f: impl FnOnce()) -> String {
    #[derive(Clone)]
    struct Buffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buffer {
        type Writer = Self;
        fn make_writer(&'a self) -> Self {
            self.clone()
        }
    }
    let output = Buffer(Default::default());
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(output.clone())
        .finish();
    crate::test_tracing::with_subscriber(subscriber, f);
    String::from_utf8(output.0.lock().unwrap().clone()).unwrap()
}

fn scripted_tester(
    target: &Target,
    ssl3_supported: Option<bool>,
    cbc_connection: Option<bool>,
    cbc_supported: Option<bool>,
) -> PoodleTester<'_> {
    script_tester(
        target,
        ssl3_supported,
        cbc_connection,
        cbc_supported,
        identical_reactions,
    )
}

fn script_tester(
    target: &Target,
    ssl3_supported: Option<bool>,
    cbc_connection: Option<bool>,
    cbc_supported: Option<bool>,
    script: RecordScript,
) -> PoodleTester<'_> {
    PoodleTester::new(target).with_probe_backend(Arc::new(ScriptedProbeBackend {
        ssl3_supported,
        cbc_connection,
        cbc_supported,
        script,
        calls: Default::default(),
    }))
}

fn zero_length_tester(target: &Target, script: RecordScript) -> PoodleTester<'_> {
    script_tester(target, Some(false), Some(true), Some(true), script)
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
    // SSL 3.0 is off, yet the TLS CBC records are still sent.
    assert!(!tls_only_cbc.inconclusive && !tls_only_cbc.vulnerable);
    assert!(tls_only_cbc.details.contains("CVE-2019-1559"));
    assert!(tls_only_cbc.details.contains("same reaction"));

    let no_cbc = scripted_tester(&target, Some(true), Some(false), Some(false))
        .test_openssl_0length(&target)
        .await
        .unwrap();
    assert!(!no_cbc.inconclusive && !no_cbc.vulnerable);
}

#[tokio::test(start_paused = true)]
async fn test_all_variants_exercises_deterministic_response_and_timing_probes() {
    let target = example_com_loopback_target(443);
    let tester = script_tester(
        &target,
        Some(true),
        Some(true),
        Some(true),
        oracle_reactions,
    );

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
        result.variants[5].vulnerable,
        "the scripted zero-length oracle is reported"
    );
}

#[tokio::test(start_paused = true)]
async fn test_basic_tls_poodle_path() {
    let target = example_com_loopback_target(443);
    let tester = script_tester(
        &target,
        Some(true),
        Some(true),
        Some(true),
        oracle_reactions,
    );
    let basic_result = tester
        .test()
        .await
        .expect("scripted basic test should pass");
    assert_eq!(basic_result.tls_poodle, Some(true));
}

/// Regression: every CBC server was reported inconclusive because the probe
/// could not send encrypted zero-length records. The oracle signature
/// (valid padding keeps the connection open, invalid padding closes it) in
/// every round is now reported as vulnerable.
#[tokio::test]
async fn zero_length_oracle_signature_is_vulnerable() {
    let target = example_com_loopback_target(443);
    let result = zero_length_tester(&target, oracle_reactions)
        .test_openssl_0length(&target)
        .await
        .unwrap();
    assert!(result.vulnerable && !result.inconclusive);
    assert!(result.details.contains("3/3 rounds"), "{}", result.details);
}

#[tokio::test]
async fn zero_length_identical_reactions_are_not_vulnerable() {
    let target = example_com_loopback_target(443);
    let result = zero_length_tester(&target, identical_reactions)
        .test_openssl_0length(&target)
        .await
        .unwrap();
    assert!(!result.vulnerable && !result.inconclusive);
    assert!(
        result.details.contains("same reaction"),
        "{}",
        result.details
    );
}

#[tokio::test]
async fn zero_length_inconsistent_reactions_are_inconclusive() {
    // The oracle signature in the first round only.
    fn first_round_oracle(
        record: CraftedRecord,
        suites: CbcSuites,
        call: usize,
    ) -> Result<Option<RecordObservation>> {
        match call {
            0 | 1 => oracle_reactions(record, suites, call),
            _ => identical_reactions(record, suites, call),
        }
    }
    let target = example_com_loopback_target(443);
    let result = zero_length_tester(&target, first_round_oracle)
        .test_openssl_0length(&target)
        .await
        .unwrap();
    assert!(!result.vulnerable && result.inconclusive);
    assert!(
        result.details.contains("1/3 rounds matched"),
        "{}",
        result.details
    );
}

#[tokio::test]
async fn zero_length_falls_back_from_sha384_to_any_aes_cbc() {
    fn sha384_unsupported(
        record: CraftedRecord,
        suites: CbcSuites,
        call: usize,
    ) -> Result<Option<RecordObservation>> {
        match suites {
            CbcSuites::Sha384 => Ok(None),
            CbcSuites::AnyAesCbc => oracle_reactions(record, suites, call),
        }
    }
    let target = example_com_loopback_target(443);
    let result = zero_length_tester(&target, sha384_unsupported)
        .test_openssl_0length(&target)
        .await
        .unwrap();
    assert!(result.vulnerable, "{}", result.details);
}

#[tokio::test]
async fn zero_length_without_aes_cbc_suite_is_inconclusive() {
    fn no_suite(_: CraftedRecord, _: CbcSuites, _: usize) -> Result<Option<RecordObservation>> {
        Ok(None)
    }
    let target = example_com_loopback_target(443);
    let result = zero_length_tester(&target, no_suite)
        .test_openssl_0length(&target)
        .await
        .unwrap();
    assert!(!result.vulnerable && result.inconclusive);
    assert!(
        result.details.contains("no AES-CBC suite"),
        "{}",
        result.details
    );
}

#[test]
fn zero_length_probe_failure_is_logged_and_inconclusive() {
    fn fails_on_invalid(
        record: CraftedRecord,
        _: CbcSuites,
        _: usize,
    ) -> Result<Option<RecordObservation>> {
        match record {
            CraftedRecord::ZeroLength {
                valid_padding: false,
            } => Err(crate::TlsError::Other("scripted reset".to_string())),
            _ => observed(ALERT_CLOSE, 1.0),
        }
    }
    let target = example_com_loopback_target(443);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut result = None;
    let logs = capture_logs(|| {
        result = Some(
            runtime
                .block_on(
                    zero_length_tester(&target, fails_on_invalid).test_openssl_0length(&target),
                )
                .unwrap(),
        );
    });
    let result = result.unwrap();
    assert!(!result.vulnerable && result.inconclusive);
    assert!(
        result.details.contains("scripted reset"),
        "{}",
        result.details
    );
    assert!(
        logs.contains("vulnerability.poodle.crafted_record.probe_failed"),
        "{logs}"
    );
    assert!(logs.contains("\"error_code\":\"other\""), "{logs}");
    assert!(logs.contains("\"variant\":\"OpenSSL 0-Length\""), "{logs}");
    assert!(
        !logs.contains("scripted reset"),
        "raw error text must not be logged: {logs}"
    );
    assert!(
        !logs.contains("vulnerability.poodle.openssl_0length.verdict"),
        "{logs}"
    );

    // A completed verdict is logged too.
    let logs = capture_logs(|| {
        zero_length_result(&[(ALERT_OPEN, ALERT_CLOSE)]);
    });
    assert!(
        logs.contains("vulnerability.poodle.openssl_0length.verdict"),
        "{logs}"
    );
    assert!(logs.contains("\"vulnerable\":true"), "{logs}");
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
    fn fails(_: CraftedRecord, _: CbcSuites, _: usize) -> Result<Option<RecordObservation>> {
        Err(crate::TlsError::InvalidInput {
            message: "scripted probe failure".to_string(),
        })
    }
    let target = example_com_loopback_target(443);
    let tester = script_tester(&target, Some(true), Some(true), Some(true), fails);

    for result in [
        tester.test_zombie_poodle(&target).await.unwrap(),
        tester.test_goldendoodle(&target).await.unwrap(),
        tester.test_sleeping_poodle(&target).await.unwrap(),
    ] {
        assert!(result.inconclusive && !result.vulnerable, "{result:?}");
        assert!(
            result.details.contains("scripted probe failure"),
            "{}",
            result.details
        );
        assert!(
            result.details.contains("CVE-2019-5592"),
            "{}",
            result.details
        );
    }
}

/// Regression: Zombie POODLE and GOLDENDOODLE sent plaintext 55-byte records
/// before the handshake finished, which no server decrypts, so their
/// "not vulnerable" verdicts carried no evidence. Encrypted records whose
/// MAC validity (Zombie) or padding validity (GOLDENDOODLE) changes the
/// server's reaction in every round are now vulnerable.
#[tokio::test]
async fn consistent_record_reaction_differences_are_vulnerable() {
    let target = example_com_loopback_target(443);
    let tester = zero_length_tester(&target, oracle_reactions);

    let zombie = tester.test_zombie_poodle(&target).await.unwrap();
    assert!(zombie.vulnerable && !zombie.inconclusive, "{zombie:?}");
    assert!(
        zombie
            .details
            .contains("3/3 rounds (no alert, closed vs alert 20, closed)"),
        "{}",
        zombie.details
    );
    assert!(
        zombie.details.contains("leaks MAC validity"),
        "{}",
        zombie.details
    );

    let golden = tester.test_goldendoodle(&target).await.unwrap();
    assert!(golden.vulnerable && !golden.inconclusive, "{golden:?}");
    assert!(
        golden
            .details
            .contains("(alert 20, left open vs alert 20, closed)"),
        "{}",
        golden.details
    );
    assert!(
        golden.details.contains("leaks padding validity"),
        "{}",
        golden.details
    );
}

#[tokio::test]
async fn identical_record_reactions_are_not_vulnerable() {
    let target = example_com_loopback_target(443);
    let tester = zero_length_tester(&target, identical_reactions);
    for result in [
        tester.test_zombie_poodle(&target).await.unwrap(),
        tester.test_goldendoodle(&target).await.unwrap(),
    ] {
        assert!(!result.vulnerable && !result.inconclusive, "{result:?}");
        assert!(
            result
                .details
                .contains("same reaction (alert 20, closed) in 3/3 rounds"),
            "{}",
            result.details
        );
    }
}

#[test]
fn inconsistent_record_reactions_are_inconclusive_and_logged() {
    let open = RecordReaction {
        app_data: true,
        ..ALERT_OPEN
    };
    let undecryptable = RecordReaction {
        alert_description: None,
        ..ALERT_CLOSE
    };
    // A difference in one round only, or differences that change between
    // rounds, are not a reliable oracle.
    for rounds in [
        vec![
            (open, ALERT_CLOSE),
            (ALERT_CLOSE, ALERT_CLOSE),
            (ALERT_CLOSE, ALERT_CLOSE),
        ],
        vec![
            (open, ALERT_CLOSE),
            (undecryptable, ALERT_CLOSE),
            (open, ALERT_CLOSE),
        ],
        Vec::new(),
    ] {
        let mut result = None;
        let logs = capture_logs(|| {
            result = Some(response_oracle_result(
                PoodleVariant::GoldenDoodle,
                MalformedRecordType::ValidPaddingOnly,
                MalformedRecordType::BothInvalid,
                &rounds,
            ));
        });
        let result = result.unwrap();
        assert!(!result.vulnerable && result.inconclusive, "{result:?}");
        assert!(
            result.details.contains("inconsistent reactions"),
            "{}",
            result.details
        );
        assert!(
            logs.contains("vulnerability.poodle.response_oracle.verdict"),
            "{logs}"
        );
        assert!(logs.contains("\"inconclusive\":true"), "{logs}");
    }
    assert_eq!(
        describe_reaction(&open),
        "alert 20, application data, left open"
    );
    assert_eq!(
        describe_reaction(&undecryptable),
        "undecryptable alert, closed"
    );
}

/// Sleeping POODLE times encrypted records: a remote timing difference is
/// at most suspected (inconclusive), never a confirmed vulnerability.
#[tokio::test(start_paused = true)]
async fn sleeping_poodle_times_encrypted_records() {
    let target = example_com_loopback_target(443);
    let suspected = zero_length_tester(&target, oracle_reactions)
        .test_sleeping_poodle(&target)
        .await
        .unwrap();
    assert!(
        suspected.inconclusive && !suspected.vulnerable,
        "{suspected:?}"
    );
    let timing = suspected.timing_data.unwrap();
    assert_eq!(timing.valid_padding_avg_ms, 100.0);
    assert_eq!(timing.invalid_padding_avg_ms, 1.0);
    assert_eq!(timing.samples_collected, 30);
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
