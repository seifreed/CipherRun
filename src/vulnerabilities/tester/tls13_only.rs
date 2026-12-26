//! TLS 1.2-and-lower checks settled from a TLS 1.3-only protocol scan, for
//! every caller of [`VulnerabilityScanner::test_requested`].

use super::VulnerabilityScanner;
use crate::Result;
use crate::protocols::{Protocol, ProtocolTestResult};
use crate::vulnerabilities::{VulnerabilityResult, VulnerabilityType};

/// Checks whose attack needs SSL 3.0 or TLS 1.0-1.2: TLS 1.3 has no
/// heartbeat-over-TLS 1.2 record path, no ChangeCipherSpec state change, no
/// RFC 5077 session tickets, no compression and no renegotiation (RFC 8446
/// §1.2, §4.1.2, §5.1).
const TLS12_AND_LOWER_CHECKS: [VulnerabilityType; 6] = [
    VulnerabilityType::Heartbleed,
    VulnerabilityType::CCSInjection,
    VulnerabilityType::Ticketbleed,
    VulnerabilityType::CRIME,
    VulnerabilityType::Renegotiation,
    VulnerabilityType::ClientInitiatedRenegotiation,
];

/// Whether the protocol phase conclusively found TLS 1.3 and nothing older:
/// SSL 3.0 and TLS 1.0-1.2 each tested and refused, TLS 1.3 supported.
fn protocol_scan_found_tls13_only(protocols: &[ProtocolTestResult]) -> bool {
    let refused = |protocol: Protocol| {
        protocols
            .iter()
            .any(|result| result.protocol == protocol && !result.supported && !result.inconclusive)
    };
    let tls13_supported = protocols
        .iter()
        .any(|result| result.protocol == Protocol::TLS13 && result.supported);
    tls13_supported
        && [
            Protocol::SSLv3,
            Protocol::TLS10,
            Protocol::TLS11,
            Protocol::TLS12,
        ]
        .into_iter()
        .all(refused)
}

impl VulnerabilityScanner {
    /// The protocol results that can settle inconclusive TLS 1.2-and-lower
    /// checks: the caller's own protocol scan (`known`), or, when it has
    /// none (only vulnerability checks were requested, or a library caller),
    /// a protocol scan made for the purpose. The protocol tester keeps a
    /// failed probe as an inconclusive row, which settles nothing.
    pub(super) async fn protocols_for_settling(
        &self,
        known: &[ProtocolTestResult],
        vulnerabilities: &[VulnerabilityResult],
    ) -> Result<Vec<ProtocolTestResult>> {
        let unsettled = vulnerabilities.iter().any(|result| {
            result.inconclusive && TLS12_AND_LOWER_CHECKS.contains(&result.vuln_type)
        });
        // A target found gone mid-scan answers no protocol scan either.
        if !known.is_empty() || !unsettled || self.liveness.is_lost() {
            return Ok(known.to_vec());
        }
        #[rustfmt::skip]
        tracing::debug!(event_name = "vulnerability.protocol_scan.started", reason = "tls12_and_lower_checks_inconclusive", "Scanning protocols to settle inconclusive TLS 1.2-and-lower checks");
        self.protocol_tester.test_all_protocols().await
    }
}

/// A TLS 1.3-only server is not vulnerable to the TLS 1.2-and-lower checks,
/// as the testers already report when the server refuses their hello with a
/// `protocol_version` alert (testssl.sh and SSL Labs do the same). Servers
/// that refuse with `handshake_failure` instead (an X25519MLKEM768-only
/// server shares no TLS 1.2 group with any client) left those checks
/// inconclusive although the protocol phase had already settled that no
/// TLS 1.2-or-lower connection is possible, so they are settled from it.
pub(super) fn settle_tls12_and_lower_checks(
    vulnerabilities: &mut [VulnerabilityResult],
    protocols: &[ProtocolTestResult],
) {
    if !protocol_scan_found_tls13_only(protocols) {
        return;
    }
    for result in vulnerabilities
        .iter_mut()
        .filter(|result| result.inconclusive && TLS12_AND_LOWER_CHECKS.contains(&result.vuln_type))
    {
        tracing::debug!(event_name = "vulnerability.settled_by_protocol_scan", vuln_type = ?result.vuln_type, outcome = "not_vulnerable", "TLS 1.2-and-lower check settled from the TLS 1.3-only protocol scan");
        result.vulnerable = false;
        result.inconclusive = false;
        result.not_executed = false;
        result.details = "Not vulnerable - the protocol scan found TLS 1.3 only (SSL 3.0 and TLS 1.0-1.2 refused); this attack needs TLS 1.2 or lower".to_string();
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn protocol(protocol: Protocol, supported: bool, inconclusive: bool) -> ProtocolTestResult {
        ProtocolTestResult {
            protocol,
            supported,
            inconclusive,
            preferred: false,
            ciphers_count: 0,
            handshake_time_ms: None,
            heartbeat_enabled: None,
            session_resumption_caching: None,
            session_resumption_tickets: None,
            secure_renegotiation: None,
        }
    }

    fn tls13_only_protocols() -> Vec<ProtocolTestResult> {
        vec![
            protocol(Protocol::SSLv2, false, true),
            protocol(Protocol::SSLv3, false, false),
            protocol(Protocol::TLS10, false, false),
            protocol(Protocol::TLS11, false, false),
            protocol(Protocol::TLS12, false, false),
            protocol(Protocol::TLS13, true, false),
        ]
    }

    fn inconclusive(vuln_type: VulnerabilityType) -> VulnerabilityResult {
        VulnerabilityResult {
            vuln_type,
            vulnerable: false,
            not_executed: false,
            inconclusive: true,
            details: "inconclusive".to_string(),
            cve: None,
            cwe: None,
            severity: crate::vulnerabilities::Severity::Info,
        }
    }

    /// Regression: an X25519MLKEM768-only server refuses TLS 1.0-1.2 with
    /// handshake_failure, not protocol_version, so Heartbleed, CCS,
    /// Ticketbleed, CRIME and renegotiation stayed inconclusive although the
    /// protocol phase found TLS 1.3 only.
    #[test]
    fn tls13_only_protocol_scan_settles_tls12_and_lower_checks() {
        let mut results: Vec<VulnerabilityResult> = TLS12_AND_LOWER_CHECKS
            .into_iter()
            .chain([VulnerabilityType::EarlyDataReplay])
            .map(inconclusive)
            .collect();

        settle_tls12_and_lower_checks(&mut results, &tls13_only_protocols());

        for result in &results[..TLS12_AND_LOWER_CHECKS.len()] {
            assert!(!result.inconclusive, "{:?}", result.vuln_type);
            assert!(!result.vulnerable);
            assert!(result.details.contains("TLS 1.3 only"));
        }
        assert!(results.last().expect("early data result").inconclusive);
    }

    #[test]
    fn a_tls13_only_server_settles_a_check_that_was_not_run() {
        // The verdict follows from the protocol scan, so a check the lost
        // target left unrun is settled too, and no longer not executed.
        let mut results = vec![VulnerabilityResult::not_executed(
            VulnerabilityType::Heartbleed,
            "Not run",
        )];
        settle_tls12_and_lower_checks(&mut results, &tls13_only_protocols());
        assert_eq!(
            results[0].status(),
            crate::vulnerabilities::FindingStatus::NotVulnerable
        );
    }

    #[test]
    fn unsettled_protocol_scan_keeps_checks_inconclusive() {
        let mut tls12_inconclusive = tls13_only_protocols();
        tls12_inconclusive[4] = protocol(Protocol::TLS12, false, true);
        let mut no_tls13 = tls13_only_protocols();
        no_tls13[5] = protocol(Protocol::TLS13, false, false);
        let mut tls12_supported = tls13_only_protocols();
        tls12_supported[4] = protocol(Protocol::TLS12, true, false);
        let sslv3_untested = tls13_only_protocols()[2..].to_vec();

        for protocols in [
            tls12_inconclusive,
            no_tls13,
            tls12_supported,
            sslv3_untested,
            Vec::new(),
        ] {
            let mut results = vec![inconclusive(VulnerabilityType::Heartbleed)];
            settle_tls12_and_lower_checks(&mut results, &protocols);
            assert!(results[0].inconclusive, "{protocols:?}");
        }
    }

    fn scanner_for(address: std::net::SocketAddr) -> VulnerabilityScanner {
        VulnerabilityScanner::new(
            crate::utils::network::Target::with_ips(
                address.ip().to_string(),
                address.port(),
                vec![address.ip()],
            )
            .expect("lab target should be valid"),
        )
    }

    #[tokio::test]
    async fn settling_uses_the_known_protocols_or_none_when_nothing_is_unsettled() {
        let scanner = scanner_for("127.0.0.1:9".parse().unwrap());
        let settled = [inconclusive(VulnerabilityType::EarlyDataReplay)];
        assert!(
            scanner
                .protocols_for_settling(&[], &settled)
                .await
                .unwrap()
                .is_empty()
        );

        let unsettled = [inconclusive(VulnerabilityType::Heartbleed)];
        let protocols = scanner
            .protocols_for_settling(&tls13_only_protocols(), &unsettled)
            .await
            .unwrap();
        assert_eq!(protocols.len(), 6);
    }

    /// Regression: the rule lived in the scanner's vulnerability phase, so a
    /// library or API caller of `VulnerabilityScanner` kept Heartbleed, CCS
    /// and the other TLS 1.2-and-lower checks inconclusive on an
    /// X25519MLKEM768-only server.
    #[tokio::test]
    async fn requested_checks_are_settled_on_a_post_quantum_only_server() {
        // TLS 1.2 is allowed but shares no group with any client, so its
        // hellos fail with handshake_failure rather than protocol_version.
        let Some(address) = crate::protocols::pq_client_hello::tests::openssl_server_from(
            "X25519MLKEM768",
            400,
            openssl::ssl::SslVersion::TLS1_2,
        ) else {
            return;
        };
        let mut request = crate::application::ScanRequest::default();
        request.scan.vulns.ccs = true;
        let target = crate::utils::network::Target::with_ips(
            address.ip().to_string(),
            address.port(),
            vec![address.ip()],
        )
        .expect("lab target should be valid");
        let scanner = VulnerabilityScanner::with_args(target, &request);

        let results = scanner.test_requested().await.unwrap();

        let ccs = results
            .iter()
            .find(|result| result.vuln_type == VulnerabilityType::CCSInjection)
            .expect("CCS injection should be tested");
        assert!(!ccs.inconclusive, "{ccs:?}");
        assert!(!ccs.vulnerable);
        assert!(ccs.details.contains("TLS 1.3 only"), "{ccs:?}");
    }

    #[tokio::test]
    async fn failed_protocol_scan_settles_nothing() {
        let scanner = VulnerabilityScanner::new(crate::utils::network::Target {
            hostname: "example.test".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        });
        let mut results = vec![inconclusive(VulnerabilityType::Heartbleed)];

        let protocols = scanner.protocols_for_settling(&[], &results).await.unwrap();
        settle_tls12_and_lower_checks(&mut results, &protocols);

        assert!(results[0].inconclusive);
    }
}
