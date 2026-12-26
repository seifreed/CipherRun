use super::*;
use crate::utils::test_support::example_com_loopback_target;
use cbc_suites::{CbcProtocol, CipherKind, Mac};
use std::sync::Arc;

struct ScriptedProbeBackend {
    ssl3_supported: Option<bool>,
    /// The families discovery finds, in the server's order.
    families: Vec<CbcFamily>,
    /// Discovery fails after the scripted families.
    discovery_error: bool,
    cbc_supported: Option<bool>,
    script: RecordScript,
    calls: std::sync::atomic::AtomicUsize,
}

/// Scripted reaction to the `call`-th crafted record.
type RecordScript = fn(CraftedRecord, CbcFamily, usize) -> Result<Option<RecordObservation>>;

const TLS12_AES_SHA: CbcFamily = CbcFamily {
    protocol: CbcProtocol::Tls12,
    cipher: CipherKind::Aes,
    mac: Mac::Sha1,
};
const TLS12_AES_SHA384: CbcFamily = CbcFamily {
    protocol: CbcProtocol::Tls12,
    cipher: CipherKind::Aes,
    mac: Mac::Sha384,
};
const TLS10_3DES_SHA: CbcFamily = CbcFamily {
    protocol: CbcProtocol::Tls10,
    cipher: CipherKind::TripleDes,
    mac: Mac::Sha1,
};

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
    _: CbcFamily,
    _: usize,
) -> Result<Option<RecordObservation>> {
    observed(ALERT_CLOSE, 1.0)
}

/// A server leaking padding and MAC validity, and CVE-2019-1559: valid
/// padding leaves the connection open, a valid MAC closes it silently.
fn oracle_reactions(
    record: CraftedRecord,
    _: CbcFamily,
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

    async fn supports_cbc_ciphers(
        &self,
        _target: &Target,
        _options: network_probes::ProbeOptions<'_>,
    ) -> Result<Option<bool>> {
        Ok(self.cbc_supported)
    }

    async fn accepted_cbc_family(
        &self,
        _target: &Target,
        protocol: CbcProtocol,
        excluded: &[CbcFamily],
        _options: network_probes::ProbeOptions<'_>,
    ) -> Result<Option<CbcFamily>> {
        let next = self
            .families
            .iter()
            .find(|family| family.protocol == protocol && !excluded.contains(family));
        match (next, self.discovery_error) {
            (None, true) => Err(crate::TlsError::Other(
                "scripted discovery failure".to_string(),
            )),
            (next, _) => Ok(next.copied()),
        }
    }

    async fn crafted_record_reaction(
        &self,
        _target: &Target,
        record: CraftedRecord,
        family: CbcFamily,
        _options: network_probes::ProbeOptions<'_>,
        _window: Duration,
    ) -> Result<Option<RecordObservation>> {
        let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        (self.script)(record, family, call)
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

/// A tester whose server accepts one TLS 1.2 AES-CBC family when
/// `cbc_connection` is `Some(true)` and none otherwise.
fn script_tester(
    target: &Target,
    ssl3_supported: Option<bool>,
    cbc_connection: Option<bool>,
    cbc_supported: Option<bool>,
    script: RecordScript,
) -> PoodleTester<'_> {
    let families = match cbc_connection {
        Some(true) => vec![TLS12_AES_SHA],
        _ => Vec::new(),
    };
    PoodleTester::new(target).with_probe_backend(Arc::new(ScriptedProbeBackend {
        ssl3_supported,
        families,
        discovery_error: false,
        cbc_supported,
        script,
        calls: Default::default(),
    }))
}

/// A tester whose CBC server accepts `families`.
fn family_tester(
    target: &Target,
    families: Vec<CbcFamily>,
    discovery_error: bool,
    script: RecordScript,
) -> PoodleTester<'_> {
    PoodleTester::new(target).with_probe_backend(Arc::new(ScriptedProbeBackend {
        ssl3_supported: Some(false),
        families,
        discovery_error,
        cbc_supported: Some(true),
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
    assert_eq!(
        result.details,
        "No CBC suite accepted over TLS 1.0-1.2, which this TLS padding oracle needs - not vulnerable"
    );
}

/// An SSL 3.0-only server offers CBC suites over SSL 3.0, where the TLS
/// padding oracles do not apply: the verdicts stay "not vulnerable", but
/// the details must not say the server has no CBC suites.
#[tokio::test]
async fn tls_oracle_details_on_an_ssl3_only_cbc_server_name_the_tls_versions() {
    let addr = crate::vulnerabilities::test_support::spawn_ssl3_only_server(&[0x002f]).await;
    let target = Target::with_ips(
        "localhost".to_string(),
        addr.port(),
        vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
    )
    .expect("loopback target should be valid");
    let result = PoodleTester::new(&target)
        .with_refused_protocols(vec![
            crate::protocols::Protocol::TLS12,
            crate::protocols::Protocol::TLS11,
            crate::protocols::Protocol::TLS10,
        ])
        .test_all_variants()
        .await
        .expect("POODLE variants should be classified");

    assert_eq!(result.ssl3_supported, Some(true));
    for variant in &result.variants[1..] {
        assert!(!variant.vulnerable, "{variant:?}");
        assert!(!variant.inconclusive, "{variant:?}");
        assert!(variant.details.contains("TLS 1.0-1.2"), "{variant:?}");
        assert!(
            !variant.details.contains("CBC ciphers not supported"),
            "{variant:?}"
        );
    }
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
    // Regression: a 20 ms difference whose 95% CI (1.5-38.5 ms) reaches the
    // 15 ms threshold was reported "not vulnerable"; jitter could hide the oracle.
    let not_significant = PoodleTester::sleeping_poodle_result(&variable_valid, &variable_invalid);
    assert!(not_significant.inconclusive && !not_significant.vulnerable);
    assert!(
        not_significant
            .details
            .contains("neither significant nor ruled out")
    );

    // Regression: loopback answers of about 1 ms with one 6 ms outlier have a
    // coefficient of variation above 0.5, which made the verdict flip to
    // "unreliable" between runs, although the CI rules a 15 ms oracle out.
    let mut loopback = vec![0.8; 29];
    loopback.push(6.0);
    let loopback_valid = timing_samples(&loopback);
    let loopback_invalid = timing_samples(&[0.9; 30]);
    let loopback_result = PoodleTester::sleeping_poodle_result(&loopback_valid, &loopback_invalid);
    assert!(
        !loopback_result.inconclusive && !loopback_result.vulnerable,
        "{}",
        loopback_result.details
    );
    assert!(loopback_result.details.contains("below threshold"));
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
        family: CbcFamily,
        call: usize,
    ) -> Result<Option<RecordObservation>> {
        match call {
            0 | 1 => oracle_reactions(record, family, call),
            _ => identical_reactions(record, family, call),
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

/// The 0-Length oracle shows only on unstitched suites (SHA-384 MACs,
/// 3DES): one such family is enough for a vulnerable verdict.
#[tokio::test]
async fn zero_length_oracle_on_one_family_is_vulnerable() {
    fn sha384_only(
        record: CraftedRecord,
        family: CbcFamily,
        call: usize,
    ) -> Result<Option<RecordObservation>> {
        match family {
            TLS12_AES_SHA384 => oracle_reactions(record, family, call),
            _ => identical_reactions(record, family, call),
        }
    }
    let target = example_com_loopback_target(443);
    let result = family_tester(
        &target,
        vec![TLS12_AES_SHA, TLS12_AES_SHA384],
        false,
        sha384_only,
    )
    .test_openssl_0length(&target)
    .await
    .unwrap();
    assert!(result.vulnerable && !result.inconclusive, "{result:?}");
    assert!(
        result.details.contains("[TLS 1.2 AES-CBC/SHA-384]; per CBC family: TLS 1.2 AES-CBC/SHA-1 not vulnerable, TLS 1.2 AES-CBC/SHA-384 vulnerable"),
        "{}",
        result.details
    );
}

#[tokio::test]
async fn no_testable_family_is_inconclusive() {
    let target = example_com_loopback_target(443);
    // CBC suites exist (wire probe), but none of a family the probe can
    // encrypt: TLS-1.0-only single-DES, say.
    let result = family_tester(&target, Vec::new(), false, identical_reactions)
        .test_openssl_0length(&target)
        .await
        .unwrap();
    assert!(!result.vulnerable && result.inconclusive);
    assert!(
        result
            .details
            .contains("accepted no CBC suite the probe can encrypt"),
        "{}",
        result.details
    );
    // A discovery failure is the reason given.
    let result = family_tester(&target, Vec::new(), true, identical_reactions)
        .test_zombie_poodle(&target)
        .await
        .unwrap();
    assert!(!result.vulnerable && result.inconclusive);
    assert!(
        result
            .details
            .contains("CBC suite discovery over Tls12 failed: scripted discovery failure"),
        "{}",
        result.details
    );
    // TLS POODLE cannot be judged without a testable family.
    let tester = family_tester(&target, Vec::new(), false, identical_reactions);
    assert_eq!(tester.test_tls_poodle(&target).await.unwrap(), None);
}

/// Regression: a discovery probe that failed (a reset or timeout over one
/// protocol) only added a note, so a server whose tested families were
/// clean read as not vulnerable although an accepted family on the failed
/// protocol was never tested. The verdict is inconclusive now, and so is
/// TLS POODLE, which was "not vulnerable" whatever its checks returned.
#[tokio::test]
async fn a_failed_discovery_leaves_clean_families_inconclusive() {
    let target = example_com_loopback_target(443);
    let tester = family_tester(&target, vec![TLS12_AES_SHA], true, identical_reactions);
    let zombie = tester.test_zombie_poodle(&target).await.unwrap();
    assert!(!zombie.vulnerable && zombie.inconclusive, "{zombie:?}");
    assert!(
        zombie
            .details
            .starts_with("Inconclusive - CBC family discovery did not complete; "),
        "{}",
        zombie.details
    );
    assert!(
        zombie.details.ends_with(
            "; CBC family discovery incomplete: CBC suite discovery over Tls12 failed: scripted discovery failure"
        ),
        "{}",
        zombie.details
    );
    assert_eq!(tester.test_tls_poodle(&target).await.unwrap(), None);

    // A complete discovery of clean families is a clean verdict.
    let tester = family_tester(&target, vec![TLS12_AES_SHA], false, identical_reactions);
    let zombie = tester.test_zombie_poodle(&target).await.unwrap();
    assert!(!zombie.vulnerable && !zombie.inconclusive, "{zombie:?}");
    assert_eq!(tester.test_tls_poodle(&target).await.unwrap(), Some(false));
}

#[tokio::test]
async fn a_family_refused_after_discovery_is_inconclusive() {
    fn refused(_: CraftedRecord, _: CbcFamily, _: usize) -> Result<Option<RecordObservation>> {
        Ok(None)
    }
    let target = example_com_loopback_target(443);
    let result = zero_length_tester(&target, refused)
        .test_openssl_0length(&target)
        .await
        .unwrap();
    assert!(!result.vulnerable && result.inconclusive);
    assert!(
        result.details.contains(
            "the server refused the TLS 1.2 AES-CBC/SHA-1 suites it had accepted during discovery"
        ),
        "{}",
        result.details
    );
}

/// Regression: only the server's preferred AES-CBC suite over TLS 1.1/1.2
/// was tested, so an oracle limited to TLS 1.0 or 3DES (as on the Citrix
/// and F5 devices of CVE-2019-5592) was missed. Every accepted family is
/// tested now, and a vulnerable one decides the verdict even when another
/// family's probe fails.
#[tokio::test]
async fn an_oracle_limited_to_tls10_3des_is_found() {
    fn tls10_3des_oracle(
        record: CraftedRecord,
        family: CbcFamily,
        call: usize,
    ) -> Result<Option<RecordObservation>> {
        match family {
            TLS10_3DES_SHA => oracle_reactions(record, family, call),
            TLS12_AES_SHA384 => Err(crate::TlsError::Other("scripted reset".to_string())),
            _ => identical_reactions(record, family, call),
        }
    }
    let target = example_com_loopback_target(443);
    let tester = family_tester(
        &target,
        vec![TLS12_AES_SHA, TLS12_AES_SHA384, TLS10_3DES_SHA],
        true,
        tls10_3des_oracle,
    );
    let zombie = tester.test_zombie_poodle(&target).await.unwrap();
    assert!(zombie.vulnerable && !zombie.inconclusive, "{zombie:?}");
    assert!(
        zombie.details.starts_with("Vulnerable to Zombie POODLE"),
        "{}",
        zombie.details
    );
    assert!(
        zombie.details.ends_with("; CBC family discovery incomplete: CBC suite discovery over Tls12 failed: scripted discovery failure"),
        "{}",
        zombie.details
    );
    assert!(
        zombie.details.contains("leaks MAC validity [TLS 1.0 3DES-CBC/SHA-1]; per CBC family: TLS 1.2 AES-CBC/SHA-1 not vulnerable, TLS 1.0 3DES-CBC/SHA-1 vulnerable, TLS 1.2 AES-CBC/SHA-384 inconclusive"),
        "{}",
        zombie.details
    );
    // Without the oracle family, a failed family makes the verdict
    // inconclusive rather than not vulnerable.
    let tester = family_tester(
        &target,
        vec![TLS12_AES_SHA, TLS12_AES_SHA384],
        false,
        tls10_3des_oracle,
    );
    let golden = tester.test_goldendoodle(&target).await.unwrap();
    assert!(!golden.vulnerable && golden.inconclusive, "{golden:?}");
    assert!(
        golden
            .details
            .contains("scripted reset [TLS 1.2 AES-CBC/SHA-384]"),
        "{}",
        golden.details
    );
}

/// A probe that fails once (a lost packet among many connections) is
/// retried; only a second failure makes the family inconclusive.
#[test]
fn transient_probe_failures_are_retried_once() {
    fn first_call_fails(
        record: CraftedRecord,
        family: CbcFamily,
        call: usize,
    ) -> Result<Option<RecordObservation>> {
        match call {
            0 => Err(crate::TlsError::Other("transient".to_string())),
            _ => identical_reactions(record, family, call),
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
                .block_on(zero_length_tester(&target, first_call_fails).test_zombie_poodle(&target))
                .unwrap(),
        );
    });
    let result = result.unwrap();
    assert!(!result.vulnerable && !result.inconclusive, "{result:?}");
    assert!(logs.contains("\"outcome\":\"retrying\""), "{logs}");
    assert!(!logs.contains("\"outcome\":\"inconclusive\""), "{logs}");
}

/// Discovery takes the first family per protocol, then one per other
/// (protocol, cipher) pair, then the MAC variants, and tests at most
/// `MAX_TESTED_FAMILIES`: a server with AES and 3DES over TLS 1.0-1.2 gets
/// its TLS 1.0 3DES family tested before a second TLS 1.2 AES MAC.
#[tokio::test]
async fn families_are_ordered_and_bounded() {
    let family = |protocol, cipher, mac| CbcFamily {
        protocol,
        cipher,
        mac,
    };
    let (aes, des) = (CipherKind::Aes, CipherKind::TripleDes);
    let accepted = vec![
        family(CbcProtocol::Tls12, aes, Mac::Sha256),
        family(CbcProtocol::Tls12, aes, Mac::Sha384),
        family(CbcProtocol::Tls12, aes, Mac::Sha1),
        family(CbcProtocol::Tls12, des, Mac::Sha1),
        family(CbcProtocol::Tls11, aes, Mac::Sha1),
        family(CbcProtocol::Tls11, des, Mac::Sha1),
        family(CbcProtocol::Tls10, aes, Mac::Sha1),
        family(CbcProtocol::Tls10, des, Mac::Sha1),
    ];
    let target = example_com_loopback_target(443);
    let tester = family_tester(&target, accepted.clone(), false, identical_reactions);
    let scan = tester.cbc_families(&target).await;
    assert_eq!(
        scan.tested,
        [
            accepted[0],
            accepted[4],
            accepted[6],
            accepted[3],
            accepted[5],
            accepted[7]
        ]
    );
    assert_eq!(scan.untested, [accepted[1], accepted[2]]);
    let result = tester.test_goldendoodle(&target).await.unwrap();
    assert!(!result.vulnerable && !result.inconclusive, "{result:?}");
    assert!(
        result.details.contains("; 2 more accepted CBC families not tested (limit 6): TLS 1.2 AES-CBC/SHA-384, TLS 1.2 AES-CBC/SHA-1"),
        "{}",
        result.details
    );
    // Each check reuses the discovery.
    assert!(std::ptr::eq(scan, tester.cbc_families(&target).await));
}

/// A backend that keeps returning an already excluded family cannot make
/// discovery loop.
#[tokio::test]
async fn discovery_stops_when_a_family_repeats() {
    /// Fails its first discovery probe, then repeats one family.
    struct Repeating(std::sync::atomic::AtomicUsize);
    #[async_trait::async_trait]
    impl network_probes::ProbeBackend for Repeating {
        async fn ssl3_supported(
            &self,
            _: &Target,
            _: network_probes::ProbeOptions<'_>,
        ) -> Result<Option<bool>> {
            Ok(Some(false))
        }
        async fn supports_cbc_ciphers(
            &self,
            _: &Target,
            _: network_probes::ProbeOptions<'_>,
        ) -> Result<Option<bool>> {
            Ok(Some(true))
        }
        async fn accepted_cbc_family(
            &self,
            _: &Target,
            _: CbcProtocol,
            _: &[CbcFamily],
            _: network_probes::ProbeOptions<'_>,
        ) -> Result<Option<CbcFamily>> {
            match self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                0 => Err(crate::TlsError::Other("transient".to_string())),
                _ => Ok(Some(TLS12_AES_SHA)),
            }
        }
        async fn crafted_record_reaction(
            &self,
            _: &Target,
            _: CraftedRecord,
            _: CbcFamily,
            _: network_probes::ProbeOptions<'_>,
            _: Duration,
        ) -> Result<Option<RecordObservation>> {
            observed(ALERT_CLOSE, 1.0)
        }
    }
    let target = example_com_loopback_target(443);
    let tester =
        PoodleTester::new(&target).with_probe_backend(Arc::new(Repeating(Default::default())));
    let scan = tester.cbc_families(&target).await;
    assert_eq!(scan.tested, [TLS12_AES_SHA]);
    // The transient discovery failure was retried, so discovery is complete.
    assert_eq!(scan.failure, None);
}

#[test]
fn zero_length_probe_failure_is_logged_and_inconclusive() {
    fn fails_on_invalid(
        record: CraftedRecord,
        _: CbcFamily,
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
        zero_length_result(TLS12_AES_SHA, &[(ALERT_OPEN, ALERT_CLOSE)]);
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
    fn fails(_: CraftedRecord, _: CbcFamily, _: usize) -> Result<Option<RecordObservation>> {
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
                TLS12_AES_SHA,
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
