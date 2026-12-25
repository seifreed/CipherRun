// CBC family discovery and per-family verdicts of the POODLE oracle checks
//
// A padding-oracle bug can be limited to one record-layer configuration (a
// hardware offload for one cipher, the TLS 1.0 implicit-IV path), so the
// checks test every CBC family the server accepts, up to a bound. Discovery
// offers every suite the probe can encrypt over each protocol version and
// excludes the family of the suite the server picked, until it refuses: one
// ClientHello per accepted family and protocol, plus one refusal each.

use crate::utils::network::Target;

use super::cbc_suites::{CbcFamily, CbcProtocol};
use super::result::{PoodleVariant, PoodleVariantResult};
use super::{PoodleTester, crafted_record_inconclusive};

/// Families tested per check; each costs six connections per check (three
/// rounds of two records).
pub(super) const MAX_TESTED_FAMILIES: usize = 6;

/// The CBC families the server accepted.
#[derive(Debug, Default)]
pub(super) struct FamilyScan {
    /// Families the checks test: the server's first pick on each protocol
    /// version, then each other (protocol, cipher) pair, then the MAC
    /// variants, up to `MAX_TESTED_FAMILIES`.
    pub(super) tested: Vec<CbcFamily>,
    /// Accepted families beyond the bound.
    pub(super) untested: Vec<CbcFamily>,
    /// Why discovery stopped early, if a probe failed.
    pub(super) failure: Option<String>,
}

impl FamilyScan {
    /// Why no family could be tested.
    pub(super) fn no_family_reason(&self) -> String {
        match &self.failure {
            Some(failure) => failure.clone(),
            None => "the server accepted no CBC suite the probe can encrypt (AES, 3DES, CAMELLIA, ARIA or SEED) over TLS 1.0-1.2".to_string(),
        }
    }
}

impl PoodleTester<'_> {
    /// The accepted CBC families, discovered once per tester.
    pub(super) async fn cbc_families(&self, target: &Target) -> &FamilyScan {
        self.cbc_families
            .get_or_init(|| self.discover_families(target))
            .await
    }

    async fn discover_families(&self, target: &Target) -> FamilyScan {
        let mut found = Vec::new();
        let mut failure = None;
        for protocol in CbcProtocol::ALL {
            let mut accepted: Vec<CbcFamily> = Vec::new();
            // One retry per protocol after a transport failure.
            let mut retried = false;
            loop {
                match self
                    .probe_backend
                    .accepted_cbc_family(target, protocol, &accepted, self.probe_options())
                    .await
                {
                    Ok(Some(family)) if !accepted.contains(&family) => accepted.push(family),
                    Ok(_) => break,
                    Err(error) => {
                        log_discovery_failed(protocol, &error, retried);
                        if retried {
                            failure.get_or_insert_with(|| {
                                format!("CBC suite discovery over {protocol:?} failed: {error}")
                            });
                            break;
                        }
                        retried = true;
                    }
                }
            }
            found.extend(accepted);
        }
        let mut tested: Vec<CbcFamily> = CbcProtocol::ALL
            .iter()
            .filter_map(|protocol| found.iter().find(|family| family.protocol == *protocol))
            .copied()
            .collect();
        // Then one family per remaining (protocol, cipher) pair, as a bug
        // tends to follow a protocol's or a cipher's code path, then the
        // MAC variants.
        for family in &found {
            if !tested
                .iter()
                .any(|seen| (seen.protocol, seen.cipher) == (family.protocol, family.cipher))
            {
                tested.push(*family);
            }
        }
        for family in found {
            if !tested.contains(&family) {
                tested.push(family);
            }
        }
        let untested = tested.split_off(MAX_TESTED_FAMILIES.min(tested.len()));
        log_discovered(&tested, &untested);
        FamilyScan {
            tested,
            untested,
            failure,
        }
    }

    /// The families to test, or the verdict when there are none: no CBC
    /// support at all, an unknown answer, or no family the probe can test.
    pub(super) async fn testable_families(
        &self,
        target: &Target,
        variant: PoodleVariant,
    ) -> crate::Result<std::result::Result<&FamilyScan, PoodleVariantResult>> {
        match self
            .probe_backend
            .supports_cbc_ciphers(target, self.probe_options())
            .await?
        {
            Some(true) => {}
            Some(false) => return Ok(Err(Self::cbc_not_supported_result(variant))),
            None => return Ok(Err(Self::cbc_inconclusive_result(variant))),
        }
        let scan = self.cbc_families(target).await;
        if scan.tested.is_empty() {
            return Ok(Err(crafted_record_inconclusive(
                variant,
                &scan.no_family_reason(),
            )));
        }
        Ok(Ok(scan))
    }

    /// CBC support for the TLS POODLE verdict: `Some(true)` only when a
    /// family can be tested.
    pub(super) async fn cbc_gate(&self, target: &Target) -> crate::Result<Option<bool>> {
        Ok(
            match self
                .probe_backend
                .supports_cbc_ciphers(target, self.probe_options())
                .await?
            {
                Some(true) if self.cbc_families(target).await.tested.is_empty() => None,
                other => other,
            },
        )
    }
}

/// One verdict from the per-family verdicts: vulnerable when any family is,
/// else inconclusive when any family is or discovery failed (an accepted
/// family may be left untested), else not vulnerable. The details lead with
/// the deciding family's evidence and list every family's verdict.
pub(super) fn combine_family_results(
    variant: PoodleVariant,
    results: Vec<(CbcFamily, PoodleVariantResult)>,
    scan: &FamilyScan,
) -> PoodleVariantResult {
    let vulnerable = results.iter().any(|(_, result)| result.vulnerable);
    let family_inconclusive = !vulnerable && results.iter().any(|(_, result)| result.inconclusive);
    let inconclusive = family_inconclusive || (!vulnerable && scan.failure.is_some());
    let (family, deciding) = results
        .iter()
        .find(|(_, result)| {
            result.vulnerable == vulnerable && result.inconclusive == family_inconclusive
        })
        .unwrap_or(&results[0]);
    let mut details = format!("{} [{family}]", deciding.details);
    if inconclusive && !family_inconclusive {
        details = format!("Inconclusive - CBC family discovery did not complete; {details}");
    }
    if results.len() > 1 {
        let verdicts: Vec<String> = results
            .iter()
            .map(|(family, result)| format!("{family} {}", verdict_word(result)))
            .collect();
        details.push_str(&format!("; per CBC family: {}", verdicts.join(", ")));
    }
    if let Some(failure) = &scan.failure {
        details.push_str(&format!("; CBC family discovery incomplete: {failure}"));
    }
    if !scan.untested.is_empty() {
        let untested: Vec<String> = scan.untested.iter().map(ToString::to_string).collect();
        details.push_str(&format!(
            "; {} more accepted CBC families not tested (limit {MAX_TESTED_FAMILIES}): {}",
            untested.len(),
            untested.join(", ")
        ));
    }
    PoodleVariantResult {
        variant,
        vulnerable,
        inconclusive,
        details,
        timing_data: None,
    }
}

fn verdict_word(result: &PoodleVariantResult) -> &'static str {
    match (result.vulnerable, result.inconclusive) {
        (true, _) => "vulnerable",
        (false, true) => "inconclusive",
        (false, false) => "not vulnerable",
    }
}

fn log_discovery_failed(protocol: CbcProtocol, error: &crate::TlsError, retried: bool) {
    let outcome = if retried { "incomplete" } else { "retrying" };
    #[rustfmt::skip]
    tracing::debug!(event_name = "vulnerability.poodle.cbc_families.discovery_failed", ?protocol, error_code = error.observability_code(), retried, outcome, "POODLE CBC family discovery failed");
}

fn log_discovered(tested: &[CbcFamily], untested: &[CbcFamily]) {
    let tested: Vec<String> = tested.iter().map(ToString::to_string).collect();
    #[rustfmt::skip]
    tracing::info!(event_name = "vulnerability.poodle.cbc_families.discovered", tested = %tested.join(", "), untested = untested.len(), "POODLE CBC families discovered");
}
