// CipherRun - Conservative Aggregation: Protocol Aggregation
// Copyright (C) 2024 Marc Rivero López
// Licensed under GPL-3.0

use super::ConservativeAggregator;
use crate::protocols::{Protocol, ProtocolTestResult};
use std::collections::HashSet;

impl ConservativeAggregator {
    /// Aggregate protocols conservatively: TLS 1.2, TLS 1.3 and QUIC count
    /// as supported only when every IP accepts them, while a deprecated
    /// protocol (SSLv2, SSLv3, TLS 1.0, TLS 1.1) counts as supported when any
    /// IP accepts it, since a client can land on that address. The rows
    /// previously required every IP for deprecated protocols too, so TLS 1.0
    /// left enabled on one backend was reported as "Not supported".
    pub(super) fn aggregate_protocols_conservative(&self) -> Vec<ProtocolTestResult> {
        let mut aggregated = Vec::new();

        // Get all successful results
        let mut successful_results: Vec<_> = self
            .results
            .iter()
            .filter(|(_, r)| r.error.is_none())
            .collect();
        successful_results.sort_by_key(|(ip, _)| **ip);
        let had_failed_results = self.results.values().any(|result| result.error.is_some());

        if successful_results.is_empty() {
            return aggregated;
        }

        // For each protocol any IP was tested for (QUIC included; a protocol
        // the scan never requested, such as TLS under `--quic` alone, is not
        // reported), check if ALL IPs support it
        let tested = Protocol::all()
            .into_iter()
            .chain(std::iter::once(Protocol::QUIC))
            .filter(|protocol| {
                successful_results.iter().any(|(_, result)| {
                    result
                        .scan_result
                        .protocols
                        .iter()
                        .any(|p| p.protocol == *protocol)
                })
            })
            .collect::<Vec<_>>();
        for protocol in tested {
            let protocol_results: Vec<_> = successful_results
                .iter()
                .filter_map(|(_, result)| {
                    result
                        .scan_result
                        .protocols
                        .iter()
                        .find(|p| p.protocol == protocol)
                })
                .collect();

            let all_support = protocol_results.len() == successful_results.len()
                && protocol_results.iter().all(|result| result.supported);
            // A deprecated protocol one backend accepts is offered for certain,
            // whatever the other (or failed) backends answered.
            let accepted_somewhere =
                protocol.is_deprecated() && protocol_results.iter().any(|result| result.supported);
            let protocol_results: Vec<_> = if accepted_somewhere {
                protocol_results
                    .into_iter()
                    .filter(|result| result.supported)
                    .collect()
            } else {
                protocol_results
            };

            // Take the best protocol test result details if supported by all
            if all_support || accepted_somewhere {
                let ciphers_count = successful_results
                    .iter()
                    .filter(|(_, result)| {
                        result
                            .scan_result
                            .protocols
                            .iter()
                            .any(|p| p.protocol == protocol && p.supported)
                    })
                    .filter_map(|(_, result)| result.scan_result.ciphers.get(&protocol))
                    .flat_map(|summary| {
                        summary
                            .supported_ciphers
                            .iter()
                            .map(|cipher| cipher.openssl_name.as_str())
                    })
                    .collect::<HashSet<_>>()
                    .len();

                let preferred_count = protocol_results.iter().filter(|r| r.preferred).count();
                let preferred =
                    !protocol_results.is_empty() && preferred_count * 2 > protocol_results.len();
                let handshake_time_ms = protocol_results
                    .iter()
                    .filter_map(|result| result.handshake_time_ms)
                    .max();
                let heartbeat_enabled = worst_optional_bool(
                    protocol_results
                        .iter()
                        .copied()
                        .map(|result| result.heartbeat_enabled),
                    true,
                );
                let session_resumption_caching = worst_optional_bool(
                    protocol_results
                        .iter()
                        .copied()
                        .map(|result| result.session_resumption_caching),
                    false,
                );
                let session_resumption_tickets = worst_optional_bool(
                    protocol_results
                        .iter()
                        .copied()
                        .map(|result| result.session_resumption_tickets),
                    false,
                );
                let secure_renegotiation = worst_optional_bool(
                    protocol_results
                        .iter()
                        .copied()
                        .map(|result| result.secure_renegotiation),
                    false,
                );

                aggregated.push(ProtocolTestResult {
                    protocol,
                    supported: true,
                    inconclusive: !accepted_somewhere
                        && (had_failed_results
                            || protocol_results.iter().any(|result| result.inconclusive)),
                    preferred,
                    ciphers_count,
                    handshake_time_ms,
                    heartbeat_enabled,
                    session_resumption_caching,
                    session_resumption_tickets,
                    secure_renegotiation,
                });
            } else {
                let any_inconclusive = had_failed_results
                    || protocol_results.len() < successful_results.len()
                    || protocol_results.iter().any(|result| result.inconclusive);

                // Add as unsupported
                aggregated.push(ProtocolTestResult {
                    protocol,
                    supported: false,
                    inconclusive: any_inconclusive,
                    preferred: false,
                    ciphers_count: 0,
                    handshake_time_ms: None,
                    heartbeat_enabled: None,
                    session_resumption_caching: None,
                    session_resumption_tickets: None,
                    secure_renegotiation: None,
                });
            }
        }

        aggregated
    }
}

/// The worst value across backends: `worst` as soon as any backend reports
/// it (heartbeat enabled, no secure renegotiation, no resumption), else the
/// other value when every backend measured it, else `None`. Taking `None` on
/// disagreement hid, for example, a backend that still allows insecure
/// renegotiation behind others that do not.
fn worst_optional_bool(
    values: impl IntoIterator<Item = Option<bool>>,
    worst: bool,
) -> Option<bool> {
    let mut all_measured = true;
    for value in values {
        match value {
            Some(value) if value == worst => return Some(worst),
            Some(_) => {}
            None => all_measured = false,
        }
    }
    all_measured.then_some(!worst)
}
