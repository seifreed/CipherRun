use super::client_hello::{HelloKind, HelloProfile};
use super::dh_prime::DhOffer;
use super::network::HelloReply;
use super::{IntoleranceTestResult, IntoleranceTester};
use crate::Result;
use crate::constants::{
    ALERT_LEVEL_WARNING, ALERT_UNRECOGNIZED_NAME, CONTENT_TYPE_ALERT, CONTENT_TYPE_HANDSHAKE,
    HANDSHAKE_TYPE_SERVER_HELLO,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IntoleranceProbe {
    Detected,
    NotDetected,
    /// The check could not conclude; the reason is reported in its details.
    Inconclusive(&'static str),
}

/// A check not sent because the target was found gone.
const NOT_RUN_TARGET_LOST: &str = "not run: the target stopped answering during the scan";
/// The server refused (or never answered) the ordinary hello.
const BASELINE_INCOMPLETE: &str = "baseline probe did not complete";
/// The variant hello never reached the server, even on a second attempt.
const VARIANT_UNDELIVERED: &str =
    "the variant ClientHello could not be delivered (the connection failed before it was sent)";
/// The variant was reset while the server resets connections past a rate.
const VARIANT_THROTTLED: &str = "the server reset the variant ClientHello while it resets connections past a connection rate (it throttles this client), so the reset is not attributable to the variant";
/// The variant was refused, but so was the ordinary hello sent right after.
const BASELINE_LOST: &str = "the server refused the variant ClientHello and then the baseline ClientHello too (rate limiting or an unstable server), so the refusal is not attributable to the variant";

/// Outcome of comparing the variant with an accepted baseline.
#[derive(Debug, PartialEq, Eq)]
enum Comparison {
    Settled(IntoleranceProbe),
    /// The server refused the delivered variant; the baseline must be sent
    /// again to show the server still accepts the ordinary hello.
    VariantRefused,
}

#[derive(Clone, Copy)]
enum IntoleranceCheck {
    Extensions,
    Version,
    LongHandshake,
    SniAlert,
    CommonDhPrime,
}

impl IntoleranceCheck {
    fn key(self) -> &'static str {
        match self {
            Self::Extensions => "extension_intolerance",
            Self::Version => "version_intolerance",
            Self::LongHandshake => "long_handshake_intolerance",
            Self::SniAlert => "incorrect_sni_alerts",
            Self::CommonDhPrime => "uses_common_dh_primes",
        }
    }

    fn detected_detail(self) -> &'static str {
        match self {
            Self::Extensions => "Server rejects ClientHellos with certain extensions (bad)",
            Self::Version => {
                "Server rejects a ClientHello offering a version above TLS 1.2 (client_version 0x0304 or record-layer version 0x0305) (bad)"
            }
            Self::LongHandshake => "Server rejects ClientHello > 256 bytes (bad)",
            Self::SniAlert => {
                "Server completes the handshake but sends a warning-level unrecognized_name alert for the scanned name (breaks Java and some IE clients) (bad)"
            }
            Self::CommonDhPrime => "Server uses known weak DH primes (critical security issue)",
        }
    }

    fn mark_detected(self, result: &mut IntoleranceTestResult) {
        match self {
            Self::Extensions => result.extension_intolerance = true,
            Self::Version => result.version_intolerance = true,
            Self::LongHandshake => result.long_handshake_intolerance = true,
            Self::SniAlert => result.incorrect_sni_alerts = true,
            Self::CommonDhPrime => result.uses_common_dh_primes = true,
        }
    }
}

impl IntoleranceTester {
    pub async fn test_all(&self) -> Result<IntoleranceTestResult> {
        Ok(result_from_probes([
            self.unless_lost(Box::pin(self.test_extension_intolerance()))
                .await?,
            self.unless_lost(Box::pin(self.test_version_intolerance()))
                .await?,
            self.unless_lost(Box::pin(self.test_long_handshake_intolerance()))
                .await?,
            self.unless_lost(Box::pin(self.test_sni_alerts())).await?,
            self.unless_lost(Box::pin(self.test_common_dh_primes()))
                .await?,
        ]))
    }

    /// Run `check` unless the target was found gone (it is then not run and
    /// stays inconclusive), and count its outcome toward the next recheck.
    async fn unless_lost(
        &self,
        check: futures::future::BoxFuture<'_, Result<IntoleranceProbe>>,
    ) -> Result<IntoleranceProbe> {
        if self.liveness.is_lost() {
            return Ok(IntoleranceProbe::Inconclusive(NOT_RUN_TARGET_LOST));
        }
        let probe = check.await?;
        let unanswered = matches!(probe, IntoleranceProbe::Inconclusive(_));
        self.liveness
            .finished("intolerance_check", unanswered)
            .await;
        Ok(probe)
    }

    async fn test_extension_intolerance(&self) -> Result<IntoleranceProbe> {
        self.compare_hellos(HelloKind::Minimal, HelloKind::Extended)
            .await
    }

    /// Version intolerance in both forms: a ClientHello whose
    /// `client_version` is TLS 1.3 (0x0304) without `supported_versions`
    /// (SSL Labs' "TLS version intolerance"; RFC 8446 Appendix D requires such
    /// a hello to get TLS 1.2), and a record-layer version from the future
    /// (0x0305; RFC 5246 Appendix E.1 requires servers to accept any 0x03XX).
    async fn test_version_intolerance(&self) -> Result<IntoleranceProbe> {
        let client_version = self
            .compare_hellos(HelloKind::Extended, HelloKind::ClientVersion(0x0304))
            .await?;
        let record_version = self
            .compare_hellos(HelloKind::Versioned(0x0303), HelloKind::Versioned(0x0305))
            .await?;
        Ok(worst_probe(client_version, record_version))
    }

    async fn test_long_handshake_intolerance(&self) -> Result<IntoleranceProbe> {
        self.compare_hellos(HelloKind::Minimal, HelloKind::Long)
            .await
    }

    /// Send the baseline hello and then the variant, both from the TLS 1.2
    /// profile when the server answers that baseline with a ServerHello, and
    /// both from the TLS 1.3 profile otherwise (a TLS 1.3-only server refuses
    /// every TLS 1.2 offer, so a TLS 1.2 comparison says nothing about it).
    async fn compare_hellos(
        &self,
        baseline: HelloKind,
        variant: HelloKind,
    ) -> Result<IntoleranceProbe> {
        let mut profile = HelloProfile::Tls12;
        let mut baseline_hello = self.build_hello(baseline, profile)?;
        let mut baseline_response = self.send_client_hello(&baseline_hello).await;
        if !is_server_hello(&baseline_response) {
            profile = HelloProfile::Tls13;
            baseline_hello = self.build_hello(baseline, profile)?;
            baseline_response = self.send_client_hello(&baseline_hello).await;
        }
        let variant_reply = self
            .deliver_hello_retrying_once(&self.build_hello(variant, profile)?)
            .await;
        if variant_reply.is_reset() && self.resets_throttled() {
            #[rustfmt::skip]
            tracing::warn!(event_name = "intolerance.variant.throttled", outcome = "inconclusive", "Variant ClientHello was reset while the server throttles this client; check left inconclusive");
            return Ok(IntoleranceProbe::Inconclusive(VARIANT_THROTTLED));
        }

        Ok(
            match compare_baseline_probe(&baseline_response, variant_reply) {
                Comparison::Settled(probe) => probe,
                Comparison::VariantRefused => {
                    confirm_refusal(&self.send_client_hello(&baseline_hello).await)
                }
            },
        )
    }

    /// Whether the scanned backend resets connections past a rate.
    fn resets_throttled(&self) -> bool {
        self.target
            .socket_addrs()
            .first()
            .is_some_and(|addr| crate::utils::backend_pacer::resets_throttled(*addr))
    }

    /// A hello that never reached the server is sent once more before the
    /// check gives up on it: a single refused or timed-out connect says
    /// nothing about how the server treats the hello.
    async fn deliver_hello_retrying_once(&self, hello: &[u8]) -> HelloReply {
        match self.deliver_client_hello(hello).await {
            HelloReply::Undelivered(error) => {
                tracing::debug!(event_name = "intolerance.variant.retry", error = %error, "Variant ClientHello was not delivered; retrying once");
                self.deliver_client_hello(hello).await
            }
            delivered => delivered,
        }
    }

    /// SSL Labs' "Incorrect SNI alerts": the server completes the handshake
    /// for the scanned name but also sends a warning-level `unrecognized_name`
    /// alert, which Java and some IE versions treat as fatal. TLS 1.3 has no
    /// warning alerts, so the TLS 1.3 hello is only the fallback for a server
    /// that refuses TLS 1.2.
    async fn test_sni_alerts(&self) -> Result<IntoleranceProbe> {
        let tls12 = self.build_hello(HelloKind::Extended, HelloProfile::Tls12)?;
        let probe = classify_sni_alert(&self.send_client_hello(&tls12).await);
        if probe != IntoleranceProbe::Inconclusive(BASELINE_INCOMPLETE) {
            return Ok(probe);
        }
        let tls13 = self.build_hello(HelloKind::Extended, HelloProfile::Tls13)?;
        Ok(classify_sni_alert(&self.send_client_hello(&tls13).await))
    }

    async fn test_common_dh_primes(&self) -> Result<IntoleranceProbe> {
        let common_primes = Self::load_common_primes()?;
        Ok(classify_common_dh_prime(
            self.extract_dh_prime().await,
            &common_primes,
        ))
    }
}

/// One verdict for a check made of two comparisons: intolerance either way is
/// intolerance; otherwise an undecided comparison leaves the check undecided.
fn worst_probe(first: IntoleranceProbe, second: IntoleranceProbe) -> IntoleranceProbe {
    match (first, second) {
        (IntoleranceProbe::Detected, _) | (_, IntoleranceProbe::Detected) => {
            IntoleranceProbe::Detected
        }
        (IntoleranceProbe::Inconclusive(reason), _)
        | (_, IntoleranceProbe::Inconclusive(reason)) => IntoleranceProbe::Inconclusive(reason),
        _ => IntoleranceProbe::NotDetected,
    }
}

/// Whether a probe response starts with a ServerHello: the server accepted
/// the ClientHello. An alert, an empty close or a failed read is a refusal.
/// Warning alerts ahead of the ServerHello (unrecognized_name for the SNI)
/// do not end the handshake and are skipped.
fn is_server_hello(response: &Result<Vec<u8>>) -> bool {
    let Ok(mut bytes) = response.as_deref() else {
        return false;
    };
    while let Some(skip) = crate::protocols::tls_record::leading_warning_alert_len(bytes) {
        bytes = &bytes[skip..];
    }
    bytes.first() == Some(&CONTENT_TYPE_HANDSHAKE)
        && bytes.get(5) == Some(&HANDSHAKE_TYPE_SERVER_HELLO)
}

fn result_from_probes(probes: [IntoleranceProbe; 5]) -> IntoleranceTestResult {
    let mut result = IntoleranceTestResult::default();
    for (probe, check) in [
        (probes[0], IntoleranceCheck::Extensions),
        (probes[1], IntoleranceCheck::Version),
        (probes[2], IntoleranceCheck::LongHandshake),
        (probes[3], IntoleranceCheck::SniAlert),
        (probes[4], IntoleranceCheck::CommonDhPrime),
    ] {
        apply_probe_result(&mut result, probe, check);
    }
    result
}

fn apply_probe_result(
    result: &mut IntoleranceTestResult,
    probe: IntoleranceProbe,
    check: IntoleranceCheck,
) {
    match probe {
        IntoleranceProbe::Detected => {
            check.mark_detected(result);
            result
                .details
                .insert(check.key().to_string(), check.detected_detail().to_string());
        }
        IntoleranceProbe::Inconclusive(reason) => mark_inconclusive(result, check.key(), reason),
        IntoleranceProbe::NotDetected => {}
    }
}

/// Classifies the first flight answering a hello that names the scanned
/// host. Without a ServerHello the server did not accept the hello and the
/// check cannot conclude; with one, a warning-level `unrecognized_name` alert
/// anywhere in the flight is the incorrect SNI alert. A fatal alert for some
/// other name (Cloudflare answers `handshake_failure` to unknown names) is
/// not: RFC 6066 section 3 lets a server abort for a name it does not serve.
fn classify_sni_alert(response: &Result<Vec<u8>>) -> IntoleranceProbe {
    let Ok(flight) = response else {
        return IntoleranceProbe::Inconclusive(BASELINE_INCOMPLETE);
    };
    let mut server_hello = false;
    let mut warning = false;
    let mut rest = flight.as_slice();
    while let [content_type, _, _, len_hi, len_lo, tail @ ..] = rest {
        let body = &tail[..tail
            .len()
            .min(usize::from(u16::from_be_bytes([*len_hi, *len_lo])))];
        server_hello |= *content_type == CONTENT_TYPE_HANDSHAKE
            && body.first() == Some(&HANDSHAKE_TYPE_SERVER_HELLO);
        warning |= *content_type == CONTENT_TYPE_ALERT
            && body == [ALERT_LEVEL_WARNING, ALERT_UNRECOGNIZED_NAME];
        rest = &tail[body.len()..];
    }
    match (server_hello, warning) {
        (true, true) => IntoleranceProbe::Detected,
        (true, false) => IntoleranceProbe::NotDetected,
        (false, _) => IntoleranceProbe::Inconclusive(BASELINE_INCOMPLETE),
    }
}

/// A weak common prime is reported only when the server sent one in answer
/// to the DHE-only offer. A server that refuses DHE (or TLS 1.2 altogether)
/// has no such prime; a probe that never got an answer, or got one that says
/// nothing about DHE, leaves the check inconclusive.
fn classify_common_dh_prime(result: Result<DhOffer>, common_primes: &[String]) -> IntoleranceProbe {
    match result {
        Ok(offer) if offer.uses_weak_common_prime(common_primes) => IntoleranceProbe::Detected,
        Ok(DhOffer::Prime { bits, .. }) => {
            #[rustfmt::skip]
            tracing::debug!(event_name = "intolerance.dh_prime.measured", outcome = "not_weak_common", dh_bits = bits, "Server DHE prime is not a weak common prime");
            IntoleranceProbe::NotDetected
        }
        Ok(DhOffer::NoDhe) => {
            #[rustfmt::skip]
            tracing::debug!(event_name = "intolerance.dh_prime.not_applicable", outcome = "no_dhe", "Server refuses every DHE suite, so it sends no DH prime");
            IntoleranceProbe::NotDetected
        }
        Ok(DhOffer::Tls12Refused) => {
            #[rustfmt::skip]
            tracing::debug!(event_name = "intolerance.dh_prime.not_applicable", outcome = "tls12_refused", "Server refuses TLS 1.2, so it negotiates no finite-field DHE prime");
            IntoleranceProbe::NotDetected
        }
        Ok(DhOffer::Undetermined(reason)) => {
            #[rustfmt::skip]
            tracing::warn!(event_name = "intolerance.dh_prime.undetermined", outcome = "inconclusive", reason, "DHE-only offer did not reveal the server's DH prime");
            IntoleranceProbe::Inconclusive(reason)
        }
        Err(error) => {
            tracing::warn!(event_name = "intolerance.dh_prime.failed", outcome = "inconclusive", error = %error, "DHE-only offer got no answer; check left inconclusive");
            IntoleranceProbe::Inconclusive(BASELINE_INCOMPLETE)
        }
    }
}

/// The variant is judged against a baseline the server accepted. Only the
/// server's answer to a delivered variant counts: accepting it is tolerance,
/// refusing it (alert, close, reset or silence after the hello was sent) is a
/// candidate intolerance that [`confirm_refusal`] must still confirm. A variant
/// that never reached the server (connection refused or timed out, as under
/// rate limiting) leaves the check inconclusive, as does a refused baseline:
/// the server turned down the ordinary hello too, so the variant's fate says
/// nothing about the variation.
fn compare_baseline_probe(baseline: &Result<Vec<u8>>, variant: HelloReply) -> Comparison {
    if !is_server_hello(baseline) {
        return Comparison::Settled(IntoleranceProbe::Inconclusive(BASELINE_INCOMPLETE));
    }
    match variant {
        HelloReply::Undelivered(error) => {
            tracing::warn!(event_name = "intolerance.variant.undelivered", outcome = "inconclusive", error = %error, "Variant ClientHello never reached the server; check left inconclusive");
            Comparison::Settled(IntoleranceProbe::Inconclusive(VARIANT_UNDELIVERED))
        }
        HelloReply::Delivered(reply) if is_server_hello(&reply) => {
            Comparison::Settled(IntoleranceProbe::NotDetected)
        }
        HelloReply::Delivered(_) => Comparison::VariantRefused,
    }
}

/// A refused variant is intolerance only while the server still accepts the
/// baseline sent right after it; a server that now refuses that too (rate
/// limiting, an overloaded or restarting server) stopped answering hellos,
/// whatever they carry.
#[rustfmt::skip]
fn log_baseline_lost() { tracing::warn!(event_name = "intolerance.baseline.lost", outcome = "inconclusive", "Server refused the baseline ClientHello after refusing the variant; check left inconclusive"); }

fn confirm_refusal(baseline_recheck: &Result<Vec<u8>>) -> IntoleranceProbe {
    if is_server_hello(baseline_recheck) {
        IntoleranceProbe::Detected
    } else {
        log_baseline_lost();
        IntoleranceProbe::Inconclusive(BASELINE_LOST)
    }
}

fn mark_inconclusive(result: &mut IntoleranceTestResult, key: &str, reason: &str) {
    result.inconclusive = true;
    result.inconclusive_checks.push(key.to_string());
    result.details.insert(
        key.to_string(),
        format!("{key} test inconclusive - {reason}"),
    );
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{
        BASELINE_INCOMPLETE, BASELINE_LOST, Comparison, HelloReply, IntoleranceCheck,
        IntoleranceProbe, VARIANT_THROTTLED, VARIANT_UNDELIVERED, classify_common_dh_prime,
        classify_sni_alert, compare_baseline_probe, confirm_refusal, is_server_hello,
        mark_inconclusive, result_from_probes,
    };
    use crate::constants::ALERT_UNRECOGNIZED_NAME;
    use crate::protocols::intolerance::IntoleranceTestResult;

    fn failed_probe() -> crate::Result<Vec<u8>> {
        Err(crate::TlsError::Other("probe failed".into()))
    }

    fn server_hello() -> crate::Result<Vec<u8>> {
        Ok(vec![0x16, 0x03, 0x03, 0x00, 0x4a, 0x02, 0x00])
    }

    fn fatal_alert() -> crate::Result<Vec<u8>> {
        Ok(vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
    }

    fn settled(probe: IntoleranceProbe) -> Comparison {
        Comparison::Settled(probe)
    }

    #[test]
    fn compares_baseline_and_variant_outcomes() {
        let delivered = HelloReply::Delivered;
        let refused_connect = || {
            HelloReply::Undelivered(crate::TlsError::IoError {
                source: std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
            })
        };
        // Close, reset or silence after the hello was sent, and an alert, are
        // the server refusing the variant: still to be confirmed.
        assert_eq!(
            compare_baseline_probe(&server_hello(), delivered(failed_probe())),
            Comparison::VariantRefused
        );
        assert_eq!(
            compare_baseline_probe(&server_hello(), delivered(fatal_alert())),
            Comparison::VariantRefused
        );
        assert_eq!(
            compare_baseline_probe(&server_hello(), delivered(server_hello())),
            settled(IntoleranceProbe::NotDetected)
        );
        // A variant the server never received is not a refusal.
        assert_eq!(
            compare_baseline_probe(&server_hello(), refused_connect()),
            settled(IntoleranceProbe::Inconclusive(VARIANT_UNDELIVERED))
        );
        assert_eq!(
            compare_baseline_probe(&failed_probe(), delivered(server_hello())),
            settled(IntoleranceProbe::Inconclusive(BASELINE_INCOMPLETE))
        );
        // A baseline refused with an alert (e.g. protocol_version from a
        // TLS 1.3-only server) cannot clear the variant.
        assert_eq!(
            compare_baseline_probe(&fatal_alert(), delivered(fatal_alert())),
            settled(IntoleranceProbe::Inconclusive(BASELINE_INCOMPLETE))
        );
        // A handshake record that is not a ServerHello, or is cut short, is
        // not an acceptance either.
        assert_eq!(
            compare_baseline_probe(
                &Ok(vec![0x16, 0x03, 0x03, 0x00, 0x04, 0x0b]),
                delivered(server_hello())
            ),
            settled(IntoleranceProbe::Inconclusive(BASELINE_INCOMPLETE))
        );
        assert_eq!(
            compare_baseline_probe(&Ok(vec![0x16, 0x03]), delivered(server_hello())),
            settled(IntoleranceProbe::Inconclusive(BASELINE_INCOMPLETE))
        );
    }

    #[test]
    fn a_warning_alert_before_the_server_hello_is_an_accepted_hello() {
        // Regression: a warning unrecognized_name alert ahead of the
        // ServerHello (`openssl s_server -servername other`) read as a refused
        // baseline, so every intolerance check of a TLS 1.2 server was
        // inconclusive.
        let mut flight = vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x01, ALERT_UNRECOGNIZED_NAME];
        flight.extend_from_slice(&server_hello().unwrap());
        assert!(is_server_hello(&Ok(flight)));
        assert!(!is_server_hello(&fatal_alert()));
        assert!(!is_server_hello(&failed_probe()));
    }

    #[test]
    fn refusal_is_intolerance_only_while_the_baseline_is_still_accepted() {
        assert_eq!(confirm_refusal(&server_hello()), IntoleranceProbe::Detected);
        assert_eq!(
            confirm_refusal(&failed_probe()),
            IntoleranceProbe::Inconclusive(BASELINE_LOST)
        );
        assert_eq!(
            confirm_refusal(&fatal_alert()),
            IntoleranceProbe::Inconclusive(BASELINE_LOST)
        );
    }

    #[test]
    fn undelivered_variant_and_lost_baseline_are_logged_as_inconclusive() {
        use std::io::Write;
        use std::sync::{Arc, Mutex};

        #[derive(Clone)]
        struct Captured(Arc<Mutex<Vec<u8>>>);
        impl Write for Captured {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("log buffer").extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let output = Arc::new(Mutex::new(Vec::new()));
        let writer = Captured(output.clone());
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || writer.clone())
            .finish();
        crate::test_tracing::with_subscriber(subscriber, || {
            compare_baseline_probe(
                &server_hello(),
                HelloReply::Undelivered(crate::TlsError::NoSocketAddresses),
            );
            confirm_refusal(&failed_probe());
        });

        let output = String::from_utf8(output.lock().expect("log buffer").clone())
            .expect("logs should be UTF-8");
        let events: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).expect("log line should be JSON"))
            .collect();
        assert_eq!(events.len(), 2, "{output}");
        assert_eq!(events[0]["level"], "WARN");
        assert_eq!(
            events[0]["fields"]["event_name"],
            "intolerance.variant.undelivered"
        );
        assert_eq!(events[0]["fields"]["outcome"], "inconclusive");
        assert!(events[0]["fields"]["error"].is_string());
        assert_eq!(events[1]["level"], "WARN");
        assert_eq!(
            events[1]["fields"]["event_name"],
            "intolerance.baseline.lost"
        );
        assert_eq!(events[1]["fields"]["outcome"], "inconclusive");
    }

    #[test]
    fn marks_the_named_check_inconclusive_with_a_reason() {
        let mut result = IntoleranceTestResult::default();
        mark_inconclusive(&mut result, "version_intolerance", BASELINE_INCOMPLETE);

        assert!(result.inconclusive);
        assert_eq!(result.inconclusive_checks, ["version_intolerance"]);
        assert!(result.details["version_intolerance"].contains("baseline probe did not complete"));
    }

    #[test]
    fn result_from_probes_records_every_detection_and_clean_outcome() {
        let detected = result_from_probes([IntoleranceProbe::Detected; 5]);
        assert!(detected.extension_intolerance);
        assert!(detected.version_intolerance);
        assert!(detected.long_handshake_intolerance);
        assert!(detected.incorrect_sni_alerts);
        assert!(detected.uses_common_dh_primes);
        assert_eq!(detected.details.len(), 5);
        assert!(!detected.inconclusive);

        let clean = result_from_probes([IntoleranceProbe::NotDetected; 5]);
        assert!(clean.details.is_empty());
        assert!(!clean.inconclusive);
        assert!(!clean.extension_intolerance);
        assert!(!clean.version_intolerance);
        assert!(!clean.long_handshake_intolerance);
        assert!(!clean.incorrect_sni_alerts);
        assert!(!clean.uses_common_dh_primes);

        for check in [
            IntoleranceCheck::Extensions,
            IntoleranceCheck::Version,
            IntoleranceCheck::LongHandshake,
            IntoleranceCheck::SniAlert,
            IntoleranceCheck::CommonDhPrime,
        ] {
            assert!(!check.key().is_empty());
            assert!(!check.detected_detail().is_empty());
        }
    }

    #[test]
    fn sni_alert_outcomes_are_classified() {
        let warning = [0x15, 0x03, 0x03, 0x00, 0x02, 0x01, ALERT_UNRECOGNIZED_NAME];
        let hello = [0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00];
        let flight = |records: &[&[u8]]| Ok(records.concat());
        // Apache's misconfigured virtual host: warning alert, then the handshake.
        assert_eq!(
            classify_sni_alert(&flight(&[&warning, &hello])),
            IntoleranceProbe::Detected
        );
        assert_eq!(
            classify_sni_alert(&flight(&[&hello, &warning])),
            IntoleranceProbe::Detected
        );
        assert_eq!(
            classify_sni_alert(&flight(&[&hello])),
            IntoleranceProbe::NotDetected
        );
        // A warning about another alert, or a fatal unrecognized_name, is not it.
        let close_notify = [0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00];
        assert_eq!(
            classify_sni_alert(&flight(&[&close_notify, &hello])),
            IntoleranceProbe::NotDetected
        );
        let fatal = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, ALERT_UNRECOGNIZED_NAME];
        for refused in [
            flight(&[&fatal]),
            flight(&[&warning]),
            fatal_alert(),
            failed_probe(),
        ] {
            assert_eq!(
                classify_sni_alert(&refused),
                IntoleranceProbe::Inconclusive(BASELINE_INCOMPLETE)
            );
        }
        // A record cut short by the read still counts for what it shows.
        assert_eq!(
            classify_sni_alert(&flight(&[&warning, &[0x16, 0x03, 0x03, 0x00, 0x40, 0x02]])),
            IntoleranceProbe::Detected
        );
    }

    /// OpenSSL server (Mozilla intermediate: TLS 1.2 and 1.3) with an RSA
    /// certificate and no SNI callback, answering `connections` probes. Every
    /// suite at security level 0 is enabled so it also accepts the
    /// extensionless TLS 1.2 baseline, which OpenSSL's defaults refuse (no
    /// `signature_algorithms` means SHA-1 signatures).
    fn spawn_rsa_server(connections: usize) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
        let acceptor = rsa_acceptor();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let addr = listener.local_addr().expect("listener address");
        let server = std::thread::spawn(move || {
            for _ in 0..connections {
                let (socket, _) = listener.accept().expect("probe should connect");
                socket
                    .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                    .expect("read timeout");
                // The probe reads the first flight and hangs up.
                let _ = acceptor.accept(socket);
            }
        });
        (addr, server)
    }

    /// The RSA server answers the first probe with a ServerHello and closes
    /// its listener before that answer goes out, so every later probe finds
    /// the port refusing connections (a server that stopped accepting, as
    /// under rate limiting), never a reply to its ClientHello.
    fn spawn_rsa_server_then_refuse() -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
        let acceptor = rsa_acceptor();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let addr = listener.local_addr().expect("listener address");
        let server = std::thread::spawn(move || {
            let (socket, _) = listener.accept().expect("baseline probe should connect");
            drop(listener);
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .expect("read timeout");
            let _ = acceptor.accept(socket);
        });
        (addr, server)
    }

    #[tokio::test]
    async fn variant_that_cannot_connect_is_inconclusive_not_intolerance() {
        use crate::protocols::intolerance::client_hello::HelloKind;

        let (addr, server) = spawn_rsa_server_then_refuse();
        let mut tester = crate::protocols::intolerance::IntoleranceTester::new(
            crate::utils::network::Target::with_ips(
                "example.test".to_string(),
                addr.port(),
                vec![addr.ip()],
            )
            .expect("loopback target should be valid"),
        );
        tester.read_timeout = std::time::Duration::from_millis(300);

        let probe = tester
            .compare_hellos(HelloKind::Minimal, HelloKind::Extended)
            .await
            .expect("comparison should complete");
        server.join().expect("TLS server thread should finish");

        assert_eq!(probe, IntoleranceProbe::Inconclusive(VARIANT_UNDELIVERED));
    }

    /// The RSA server answers the baseline with a ServerHello, reads the
    /// variant and closes without a word, then either answers the baseline
    /// re-check (`keep_serving`) or has closed its listener by then.
    fn spawn_server_refusing_the_variant(
        keep_serving: bool,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
        use std::io::Read;

        let acceptor = rsa_acceptor();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let addr = listener.local_addr().expect("listener address");
        let server = std::thread::spawn(move || {
            let timeout = Some(std::time::Duration::from_secs(3));
            let (baseline, _) = listener.accept().expect("baseline probe should connect");
            baseline.set_read_timeout(timeout).expect("read timeout");
            let _ = acceptor.accept(baseline);
            let (mut variant, _) = listener.accept().expect("variant probe should connect");
            variant.set_read_timeout(timeout).expect("read timeout");
            let mut hello = [0u8; 5];
            variant
                .read_exact(&mut hello)
                .expect("variant hello should arrive");
            if !keep_serving {
                drop(listener);
                return;
            }
            drop(variant);
            let (recheck, _) = listener.accept().expect("baseline re-check should connect");
            recheck.set_read_timeout(timeout).expect("read timeout");
            let _ = acceptor.accept(recheck);
        });
        (addr, server)
    }

    async fn compare_against(addr: std::net::SocketAddr) -> IntoleranceProbe {
        use crate::protocols::intolerance::client_hello::HelloKind;

        let mut tester = crate::protocols::intolerance::IntoleranceTester::new(
            crate::utils::network::Target::with_ips(
                "example.test".to_string(),
                addr.port(),
                vec![addr.ip()],
            )
            .expect("loopback target should be valid"),
        );
        tester.read_timeout = std::time::Duration::from_millis(300);
        tester
            .compare_hellos(HelloKind::Minimal, HelloKind::Extended)
            .await
            .expect("comparison should complete")
    }

    /// The RSA server, resetting (SO_LINGER 0) the connections numbered in
    /// `resets` once their hello arrives, of `connections` in all.
    fn spawn_rsa_server_resetting(
        connections: usize,
        resets: &'static [usize],
    ) -> std::net::SocketAddr {
        use std::io::Read;

        let acceptor = rsa_acceptor();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let addr = listener.local_addr().expect("listener address");
        std::thread::spawn(move || {
            for index in 0..connections {
                let (mut socket, _) = listener.accept().expect("probe should connect");
                socket
                    .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                    .expect("read timeout");
                if resets.contains(&index) {
                    let mut hello = [0u8; 5];
                    socket.read_exact(&mut hello).expect("hello should arrive");
                    socket2::SockRef::from(&socket)
                        .set_linger(Some(std::time::Duration::ZERO))
                        .expect("linger");
                    continue;
                }
                let _ = acceptor.accept(socket);
            }
        });
        addr
    }

    /// Regression: a connection limiter's reset of the variant read as
    /// intolerance, since the baseline re-check got through. The pacer now
    /// pauses after the reset and sends the variant again, which the server
    /// accepts.
    #[tokio::test]
    async fn variant_reset_by_a_connection_limiter_is_sent_again() {
        let addr = spawn_rsa_server_resetting(3, &[1]);
        let pacer = crate::utils::test_support::fast_backend_pacer(addr);

        assert_eq!(compare_against(addr).await, IntoleranceProbe::NotDetected);
        assert_eq!(
            pacer.verdict(),
            crate::utils::backend_pacer::ResetVerdict::Throttling
        );
    }

    /// A server that resets the variant again after the cooldown resets it
    /// itself: intolerance, once the baseline still passes.
    #[tokio::test]
    async fn variant_reset_again_after_the_cooldown_is_intolerance() {
        let addr = spawn_rsa_server_resetting(4, &[1, 2]);
        let _pacer = crate::utils::test_support::fast_backend_pacer(addr);

        assert_eq!(compare_against(addr).await, IntoleranceProbe::Detected);
    }

    /// On a backend that throttles this client, a variant still reset after
    /// its runs cannot be told from the limiter: inconclusive.
    #[tokio::test]
    async fn variant_reset_on_a_throttling_backend_is_inconclusive() {
        let addr = spawn_rsa_server_resetting(5, &[0, 2, 3, 4]);
        let _pacer = crate::utils::test_support::fast_backend_pacer(addr);
        let (logs, _guard) = crate::test_tracing::capture_json_logs();

        assert_eq!(
            compare_against(addr).await,
            IntoleranceProbe::Inconclusive(VARIANT_THROTTLED)
        );
        let logs = String::from_utf8_lossy(&logs.lock().unwrap()).to_string();
        assert!(logs.contains("intolerance.variant.throttled"), "{logs}");
    }

    /// Resets end a run as resets whether or not the hello went out; an
    /// answer is a run that answered, any other failure no answer.
    #[test]
    fn hello_replies_tell_resets_apart() {
        let reset = || crate::TlsError::IoError {
            source: std::io::Error::from(std::io::ErrorKind::ConnectionReset),
        };
        assert!(HelloReply::Delivered(Err(reset())).is_reset());
        assert!(HelloReply::Undelivered(reset()).is_reset());
        assert!(!HelloReply::Delivered(Ok(vec![0x16])).is_reset());
        assert!(!HelloReply::Delivered(failed_probe()).is_reset());
    }

    #[tokio::test]
    async fn variant_closed_after_delivery_is_intolerance_when_the_baseline_still_passes() {
        let (addr, server) = spawn_server_refusing_the_variant(true);
        let probe = compare_against(addr).await;
        server.join().expect("TLS server thread should finish");

        assert_eq!(probe, IntoleranceProbe::Detected);
    }

    #[tokio::test]
    async fn variant_refusal_followed_by_a_refused_baseline_is_inconclusive() {
        let (addr, server) = spawn_server_refusing_the_variant(false);
        let probe = compare_against(addr).await;
        server.join().expect("TLS server thread should finish");

        assert_eq!(probe, IntoleranceProbe::Inconclusive(BASELINE_LOST));
    }

    /// A pre-TLS 1.3 style server: it answers a ClientHello with a bare
    /// ServerHello record, or with a handshake_failure alert when the hello's
    /// client_version is above TLS 1.2 and `intolerant`.
    fn spawn_client_version_server(intolerant: bool, connections: usize) -> std::net::SocketAddr {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let addr = listener.local_addr().expect("listener address");
        std::thread::spawn(move || {
            for mut stream in listener.incoming().take(connections).flatten() {
                let mut header = [0u8; 5];
                stream.read_exact(&mut header).expect("record header");
                let mut body = vec![0u8; usize::from(u16::from_be_bytes([header[3], header[4]]))];
                stream.read_exact(&mut body).expect("ClientHello body");
                let client_version = u16::from_be_bytes([body[4], body[5]]);
                let reply: &[u8] = if intolerant && client_version > 0x0303 {
                    &[0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x28]
                } else {
                    &[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00]
                };
                stream.write_all(reply).expect("reply");
            }
        });
        addr
    }

    async fn version_intolerance_of(addr: std::net::SocketAddr) -> IntoleranceProbe {
        let mut tester = crate::protocols::intolerance::IntoleranceTester::new(
            crate::utils::network::Target::with_ips(
                "example.test".to_string(),
                addr.port(),
                vec![addr.ip()],
            )
            .expect("loopback target should be valid"),
        );
        tester.read_timeout = std::time::Duration::from_millis(300);
        tester
            .test_version_intolerance()
            .await
            .expect("version check should complete")
    }

    #[tokio::test]
    async fn client_version_intolerance_is_detected() {
        // Regression: only the record-layer version was varied, so a server
        // refusing client_version 0x0304 (classic TLS version intolerance,
        // SSL Labs' protocolIntolerance) was reported as handling version
        // negotiation properly.
        let probe = version_intolerance_of(spawn_client_version_server(true, 5)).await;
        assert_eq!(probe, IntoleranceProbe::Detected);

        let probe = version_intolerance_of(spawn_client_version_server(false, 4)).await;
        assert_eq!(probe, IntoleranceProbe::NotDetected);
    }

    #[test]
    fn two_comparisons_report_the_worst_outcome() {
        use IntoleranceProbe::{Detected, Inconclusive, NotDetected};
        let undecided = Inconclusive(BASELINE_INCOMPLETE);
        assert_eq!(super::worst_probe(Detected, NotDetected), Detected);
        assert_eq!(super::worst_probe(undecided, Detected), Detected);
        assert_eq!(super::worst_probe(NotDetected, undecided), undecided);
        assert_eq!(super::worst_probe(undecided, NotDetected), undecided);
        assert_eq!(super::worst_probe(NotDetected, NotDetected), NotDetected);
    }

    fn rsa_acceptor() -> openssl::ssl::SslAcceptor {
        rsa_acceptor_builder().build()
    }

    fn rsa_acceptor_builder() -> openssl::ssl::SslAcceptorBuilder {
        use openssl::ssl::{SslAcceptor, SslMethod};

        let key = openssl::pkey::PKey::from_rsa(
            openssl::rsa::Rsa::generate(2048).expect("RSA key should generate"),
        )
        .expect("private key should build");
        let mut name = openssl::x509::X509NameBuilder::new().expect("name builder");
        name.append_entry_by_text("CN", "example.test")
            .expect("common name should be set");
        let name = name.build();
        let mut certificate = openssl::x509::X509::builder().expect("certificate builder");
        certificate.set_version(2).expect("version");
        certificate.set_subject_name(&name).expect("subject");
        certificate.set_issuer_name(&name).expect("issuer");
        certificate.set_pubkey(&key).expect("public key");
        certificate
            .set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).expect("start"))
            .expect("start time");
        certificate
            .set_not_after(&openssl::asn1::Asn1Time::days_from_now(1).expect("end"))
            .expect("end time");
        certificate
            .sign(&key, openssl::hash::MessageDigest::sha256())
            .expect("certificate should be signed");
        let mut acceptor =
            SslAcceptor::mozilla_intermediate(SslMethod::tls()).expect("TLS acceptor should build");
        acceptor.set_private_key(&key).expect("private key");
        acceptor
            .set_certificate(&certificate.build())
            .expect("certificate");
        acceptor
            .set_cipher_list("ALL:@SECLEVEL=0")
            .expect("cipher list");
        acceptor
    }

    /// RSA server whose SNI callback accepts `example.test` and answers any
    /// other name with `unknown`: a warning alert (Apache with no virtual host
    /// for the name) or a fatal alert other than `unrecognized_name` (Cloudflare
    /// sends `handshake_failure`; rust-openssl 0.10.80 names `illegal_parameter`).
    fn spawn_sni_server(
        connections: usize,
        unknown: openssl::ssl::SniError,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
        use openssl::ssl::{NameType, SniError, SslAlert};

        let mut builder = rsa_acceptor_builder();
        builder.set_servername_callback(move |ssl, alert| {
            if ssl.servername(NameType::HOST_NAME) == Some("example.test") {
                return Ok(());
            }
            *alert = match unknown {
                SniError::ALERT_WARNING => SslAlert::UNRECOGNIZED_NAME,
                _ => SslAlert::ILLEGAL_PARAMETER,
            };
            Err(unknown)
        });
        let acceptor = builder.build();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let addr = listener.local_addr().expect("listener address");
        let server = std::thread::spawn(move || {
            for _ in 0..connections {
                let (socket, _) = listener.accept().expect("probe should connect");
                socket
                    .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                    .expect("read timeout");
                let _ = acceptor.accept(socket);
            }
        });
        (addr, server)
    }

    async fn sni_probe(addr: std::net::SocketAddr, name: &str) -> IntoleranceProbe {
        let target =
            crate::utils::network::Target::with_ips(name.to_string(), addr.port(), vec![addr.ip()])
                .expect("loopback target should be valid");
        let mut tester = crate::protocols::intolerance::IntoleranceTester::new(target);
        tester.read_timeout = std::time::Duration::from_millis(300);
        tester
            .test_sni_alerts()
            .await
            .expect("SNI probe should complete")
    }

    #[tokio::test]
    async fn sni_probe_detects_a_warning_unrecognized_name_alert_on_a_working_handshake() {
        let (addr, server) = spawn_sni_server(1, openssl::ssl::SniError::ALERT_WARNING);
        let probe = sni_probe(addr, "www.example.test").await;
        server.join().expect("TLS server thread should finish");

        assert_eq!(probe, IntoleranceProbe::Detected);
    }

    #[tokio::test]
    async fn sni_probe_does_not_blame_a_fatal_alert_for_names_the_server_does_not_serve() {
        // Cloudflare answers handshake_failure to an unknown name and serves
        // the scanned one: SSL Labs reports "Incorrect SNI alerts: No".
        let (addr, server) = spawn_sni_server(1, openssl::ssl::SniError::ALERT_FATAL);
        let probe = sni_probe(addr, "example.test").await;
        server.join().expect("TLS server thread should finish");

        assert_eq!(probe, IntoleranceProbe::NotDetected);
    }

    #[tokio::test]
    async fn sni_probe_does_not_blame_sni_for_an_openssl_server_without_sni_callback() {
        let (addr, server) = spawn_rsa_server(1);

        let target = crate::utils::network::Target::with_ips(
            "example.test".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("loopback target should be valid");
        let probe = crate::protocols::intolerance::IntoleranceTester::new(target)
            .test_sni_alerts()
            .await
            .expect("SNI probe should complete");
        server.join().expect("TLS server thread should finish");

        assert_eq!(probe, IntoleranceProbe::NotDetected);
    }

    #[test]
    fn common_dh_prime_outcomes_are_classified() {
        use crate::protocols::intolerance::dh_prime::DhOffer;

        let primes = vec!["ABCD".to_string()];
        let prime = |hex: &str, bits| {
            Ok(DhOffer::Prime {
                hex: hex.to_string(),
                bits,
            })
        };
        assert_eq!(
            classify_common_dh_prime(prime("abcd", 1024), &primes),
            IntoleranceProbe::Detected
        );
        assert_eq!(
            classify_common_dh_prime(prime("ABCD", 2048), &primes),
            IntoleranceProbe::NotDetected
        );
        assert_eq!(
            classify_common_dh_prime(prime("1234", 1024), &primes),
            IntoleranceProbe::NotDetected
        );
        assert_eq!(
            classify_common_dh_prime(Ok(DhOffer::NoDhe), &primes),
            IntoleranceProbe::NotDetected
        );
        assert_eq!(
            classify_common_dh_prime(Ok(DhOffer::Tls12Refused), &primes),
            IntoleranceProbe::NotDetected
        );
        assert_eq!(
            classify_common_dh_prime(Ok(DhOffer::Undetermined("why")), &primes),
            IntoleranceProbe::Inconclusive("why")
        );
        assert_eq!(
            classify_common_dh_prime(
                Err(crate::TlsError::Other("handshake failed".into())),
                &primes
            ),
            IntoleranceProbe::Inconclusive(BASELINE_INCOMPLETE)
        );
    }

    #[test]
    fn inconclusive_dh_prime_outcomes_are_logged_as_warnings() {
        use crate::protocols::intolerance::dh_prime::DhOffer;
        use std::io::Write;
        use std::sync::{Arc, Mutex};

        #[derive(Clone)]
        struct Captured(Arc<Mutex<Vec<u8>>>);
        impl Write for Captured {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("log buffer").extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let output = Arc::new(Mutex::new(Vec::new()));
        let writer = Captured(output.clone());
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || writer.clone())
            .finish();
        crate::test_tracing::with_subscriber(subscriber, || {
            classify_common_dh_prime(Ok(DhOffer::NoDhe), &[]);
            classify_common_dh_prime(Ok(DhOffer::Undetermined("cut short")), &[]);
            classify_common_dh_prime(Err(crate::TlsError::NoSocketAddresses), &[]);
        });

        let output = String::from_utf8(output.lock().expect("log buffer").clone())
            .expect("logs should be UTF-8");
        let events: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).expect("log line should be JSON"))
            .collect();
        assert_eq!(events.len(), 2, "{output}");
        assert_eq!(
            events[0]["fields"]["event_name"],
            "intolerance.dh_prime.undetermined"
        );
        assert_eq!(events[0]["fields"]["reason"], "cut short");
        assert_eq!(
            events[1]["fields"]["event_name"],
            "intolerance.dh_prime.failed"
        );
        assert!(events[1]["fields"]["error"].is_string());
        for event in &events {
            assert_eq!(event["level"], "WARN");
            assert_eq!(event["fields"]["outcome"], "inconclusive");
        }
    }

    #[tokio::test]
    async fn common_dh_prime_check_reaches_dhe_behind_an_ecdhe_preference() {
        use crate::protocols::intolerance::dh_prime::tests::spawn_tls12_server;

        let probe = |cipher_list: &'static str,
                     dh: Option<openssl::dh::Dh<openssl::pkey::Params>>| async move {
            let addr = spawn_tls12_server(cipher_list, dh, 1);
            let mut tester = crate::protocols::intolerance::IntoleranceTester::new(
                crate::utils::network::Target::with_ips(
                    "example.test".to_string(),
                    addr.port(),
                    vec![addr.ip()],
                )
                .expect("loopback target should be valid"),
            );
            tester.read_timeout = std::time::Duration::from_secs(2);
            tester
                .test_common_dh_primes()
                .await
                .expect("check should complete")
        };
        let both = "ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0";

        // RFC 5114 1024-bit group: common and small enough to be weak.
        assert_eq!(
            probe(both, Some(openssl::dh::Dh::get_1024_160().expect("group"))).await,
            IntoleranceProbe::Detected
        );
        // RFC 3526 group 14 (2048 bits): common, but too large to precompute.
        assert_eq!(
            probe(
                both,
                Some(
                    openssl::dh::Dh::from_pqg(
                        openssl::bn::BigNum::get_rfc3526_prime_2048().expect("RFC 3526 prime"),
                        None,
                        openssl::bn::BigNum::from_u32(2).expect("generator"),
                    )
                    .expect("RFC 3526 group")
                )
            )
            .await,
            IntoleranceProbe::NotDetected
        );
        // No DHE suite at all: handshake_failure.
        assert_eq!(
            probe("ECDHE-RSA-AES128-GCM-SHA256", None).await,
            IntoleranceProbe::NotDetected
        );
    }

    #[tokio::test]
    async fn test_all_marks_network_failures_inconclusive() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")
            .expect("ephemeral loopback port should be available");
        let port = listener
            .local_addr()
            .expect("bound address should exist")
            .port();
        drop(listener);

        let target = crate::utils::network::Target::with_ips(
            "example.test".to_string(),
            port,
            vec![std::net::Ipv4Addr::LOCALHOST.into()],
        )
        .expect("loopback target should be valid");
        let result = crate::protocols::intolerance::IntoleranceTester::new(target)
            .test_all()
            .await
            .expect("network failures are reported in the result");

        assert!(result.inconclusive);
        assert_eq!(
            result.inconclusive_checks,
            [
                "extension_intolerance",
                "version_intolerance",
                "long_handshake_intolerance",
                "incorrect_sni_alerts",
                "uses_common_dh_primes",
            ]
        );
        assert_eq!(result.details.len(), 5);
        assert!(result.details.values().all(|detail| {
            detail.contains("inconclusive") && detail.contains("baseline probe did not complete")
        }));
    }

    /// Regression: the probe hellos offered only AEAD suites, so a CBC-only
    /// TLS 1.2 server (AES128-SHA, ECDHE-RSA-AES128-SHA) refused every
    /// baseline and all intolerance checks came out inconclusive.
    #[tokio::test]
    async fn test_all_concludes_on_a_cbc_only_server() {
        use crate::protocols::intolerance::dh_prime::tests::spawn_tls12_server;

        let addr = spawn_tls12_server("AES128-SHA:ECDHE-RSA-AES128-SHA:@SECLEVEL=0", None, 64);
        let mut tester = crate::protocols::intolerance::IntoleranceTester::new(
            crate::utils::network::Target::with_ips(
                "example.test".to_string(),
                addr.port(),
                vec![addr.ip()],
            )
            .expect("loopback target should be valid"),
        );
        tester.read_timeout = std::time::Duration::from_secs(2);
        let extended = tester
            .build_hello(
                crate::protocols::intolerance::client_hello::HelloKind::Extended,
                crate::protocols::intolerance::client_hello::HelloProfile::Tls12,
            )
            .expect("hello should build");
        assert!(extended.len() < 256, "{}", extended.len());
        let result = tester.test_all().await.expect("checks should complete");
        assert!(result.inconclusive_checks.is_empty(), "{result:?}");
    }

    /// Regression: the extension and long-handshake baselines carried no SNI
    /// while their variants did, so on a server routing by name (badssl.com:
    /// `rc4.badssl.com` serves only RC4, the default host modern suites) the
    /// baseline reached the default host and the variant the scanned one, and
    /// the scanned host's refusal of the probe suites read as intolerance.
    #[tokio::test]
    async fn a_name_routed_host_refusing_the_probe_suites_is_not_intolerant() {
        use crate::protocols::intolerance::client_hello::{HelloKind, HelloProfile};
        use openssl::ssl::{NameType, SniError, SslAlert};

        let mut builder = rsa_acceptor_builder();
        builder.set_servername_callback(|ssl, alert| {
            if ssl.servername(NameType::HOST_NAME) == Some("legacy.test") {
                *alert = SslAlert::ILLEGAL_PARAMETER;
                return Err(SniError::ALERT_FATAL);
            }
            Ok(())
        });
        let acceptor = builder.build();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let addr = listener.local_addr().expect("listener address");
        std::thread::spawn(move || {
            for socket in listener.incoming().flatten() {
                socket
                    .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                    .expect("read timeout");
                drop(acceptor.accept(socket));
            }
        });
        let tester = |name: &str| {
            let mut tester = crate::protocols::intolerance::IntoleranceTester::new(
                crate::utils::network::Target::with_ips(
                    name.to_string(),
                    addr.port(),
                    vec![addr.ip()],
                )
                .expect("loopback target should be valid"),
            );
            tester.read_timeout = std::time::Duration::from_secs(2);
            tester
        };

        let result = tester("legacy.test")
            .test_all()
            .await
            .expect("checks should complete");
        assert!(!result.extension_intolerance, "{result:?}");
        assert!(!result.long_handshake_intolerance, "{result:?}");
        for check in ["extension_intolerance", "long_handshake_intolerance"] {
            assert!(
                result.inconclusive_checks.iter().any(|name| name == check),
                "{result:?}"
            );
        }

        // An IP target has no name to send: its minimal hello carries no
        // extension at all (SNI is 9 bytes plus the name, and the extension
        // block's 2-byte length goes with it).
        let minimal = |name: &str| {
            tester(name)
                .build_hello(HelloKind::Minimal, HelloProfile::Tls12)
                .expect("hello should build")
                .len()
        };
        assert_eq!(
            minimal("legacy.test") - minimal("127.0.0.1"),
            9 + "legacy.test".len() + 2
        );
    }

    #[tokio::test]
    async fn test_all_probes_a_tls13_only_server_with_tls13_hellos() {
        // Every TLS 1.2 hello draws protocol_version from this server; the
        // comparisons must fall back to TLS 1.3 hellos and actually conclude
        // instead of reporting a clean result built on two refusals.
        let addr = crate::utils::test_support::spawn_ml_dsa_tls13_server(64);
        let mut tester = crate::protocols::intolerance::IntoleranceTester::new(
            crate::utils::test_support::localhost_target(addr.port()),
        );
        tester.read_timeout = std::time::Duration::from_millis(300);

        let result = tester.test_all().await.expect("probes should complete");

        assert!(!result.inconclusive, "{:?}", result.details);
        assert!(result.inconclusive_checks.is_empty());
        assert!(!result.extension_intolerance);
        assert!(!result.version_intolerance);
        assert!(!result.long_handshake_intolerance);
        assert!(!result.incorrect_sni_alerts);
        assert!(!result.uses_common_dh_primes);
        assert!(result.details.is_empty());
    }

    /// Regression: the TLS 1.3 hellos listed classical groups only, so an
    /// X25519MLKEM768-only server refused every baseline and each check was
    /// inconclusive.
    #[tokio::test]
    async fn test_all_measures_a_post_quantum_only_server() {
        let Some(addr) =
            crate::protocols::pq_client_hello::tests::openssl_tls13_server("X25519MLKEM768", 64)
        else {
            return;
        };
        let mut tester = crate::protocols::intolerance::IntoleranceTester::new(
            crate::utils::test_support::localhost_target(addr.port()),
        );
        tester.read_timeout = std::time::Duration::from_millis(500);

        let result = tester.test_all().await.expect("probes should complete");

        for check in [
            "extension_intolerance",
            "version_intolerance",
            "long_handshake_intolerance",
        ] {
            assert!(
                !result.inconclusive_checks.iter().any(|name| name == check),
                "{check}: {:?}",
                result.details
            );
        }
        assert!(!result.extension_intolerance);
        assert!(!result.version_intolerance);
        assert!(!result.long_handshake_intolerance);
    }

    #[tokio::test]
    async fn tls13_only_server_refuses_the_tls12_baseline() {
        use crate::protocols::intolerance::client_hello::{HelloKind, HelloProfile};

        let addr = crate::utils::test_support::spawn_ml_dsa_tls13_server(2);
        let mut tester = crate::protocols::intolerance::IntoleranceTester::new(
            crate::utils::test_support::localhost_target(addr.port()),
        );
        tester.read_timeout = std::time::Duration::from_millis(300);

        let tls12 = tester
            .send_client_hello(
                &tester
                    .build_hello(HelloKind::Minimal, HelloProfile::Tls12)
                    .expect("hello should build"),
            )
            .await;
        let tls13 = tester
            .send_client_hello(
                &tester
                    .build_hello(HelloKind::Minimal, HelloProfile::Tls13)
                    .expect("hello should build"),
            )
            .await;

        assert!(!super::is_server_hello(&tls12));
        assert!(super::is_server_hello(&tls13));
    }

    #[tokio::test]
    async fn test_all_concludes_on_a_tls12_capable_server() {
        let (addr, _server) = spawn_rsa_server(64);
        let mut tester = crate::protocols::intolerance::IntoleranceTester::new(
            crate::utils::network::Target::with_ips(
                "example.test".to_string(),
                addr.port(),
                vec![addr.ip()],
            )
            .expect("loopback target should be valid"),
        );
        tester.read_timeout = std::time::Duration::from_millis(300);

        let result = tester.test_all().await.expect("probes should complete");

        assert!(!result.inconclusive, "{:?}", result.details);
        assert!(!result.extension_intolerance);
        assert!(!result.version_intolerance);
        assert!(!result.long_handshake_intolerance);
        assert!(!result.incorrect_sni_alerts);
        assert!(!result.uses_common_dh_primes);
    }

    #[tokio::test]
    async fn tls12_capable_server_accepts_every_tls12_probe_hello() {
        use crate::protocols::intolerance::client_hello::{HelloKind, HelloProfile};

        let kinds = [
            HelloKind::Minimal,
            HelloKind::Extended,
            HelloKind::Versioned(0x0303),
            HelloKind::Versioned(0x0305),
            HelloKind::Long,
        ];
        let (addr, server) = spawn_rsa_server(kinds.len());
        let mut tester = crate::protocols::intolerance::IntoleranceTester::new(
            crate::utils::network::Target::with_ips(
                "example.test".to_string(),
                addr.port(),
                vec![addr.ip()],
            )
            .expect("loopback target should be valid"),
        );
        tester.read_timeout = std::time::Duration::from_millis(300);

        for kind in kinds {
            let response = tester
                .send_client_hello(
                    &tester
                        .build_hello(kind, HelloProfile::Tls12)
                        .expect("hello should build"),
                )
                .await;
            assert!(
                super::is_server_hello(&response),
                "{kind:?}: {response:02x?}"
            );
        }
        server.join().expect("TLS server thread should finish");
    }
}
