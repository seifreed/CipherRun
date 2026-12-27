use super::{Protocol, Severity, VulnerabilityResult, VulnerabilityScanner, VulnerabilityType};
use crate::Result;

impl VulnerabilityScanner {
    pub async fn test_drown(&self) -> Result<VulnerabilityResult> {
        use crate::vulnerabilities::drown::{DrownTester, Sslv2Status};

        let tester = DrownTester::new(self.target.clone()).with_starttls(
            self.starttls,
            self.starttls_hostname.clone(),
            self.starttls_server_mode,
        );
        let result = tester.test().await?;
        // A server that speaks SSLv2 but rejected our probe (Probable) is not a
        // confirmed DROWN oracle, but it is not clean either — report it as
        // inconclusive (manual review with other ciphers/ports) rather than a
        // hard vulnerable verdict or a clean pass.
        let inconclusive = !result.vulnerable
            && matches!(
                result.sslv2_status,
                None | Some(Sslv2Status::Suspicious | Sslv2Status::Probable)
            );

        Ok(VulnerabilityResult {
            vuln_type: VulnerabilityType::DROWN,
            vulnerable: result.vulnerable,
            not_executed: false,
            inconclusive,
            details: result.details,
            cve: Some("CVE-2016-0800".to_string()),
            cwe: Some("CWE-327".to_string()),
            severity: vulnerability_severity(result.vulnerable, Severity::High),
        })
    }

    pub async fn test_starttls_injection(&self) -> Result<VulnerabilityResult> {
        use crate::vulnerabilities::starttls_injection::StarttlsInjectionTester;

        let result = StarttlsInjectionTester::new(self.target.clone())
            .with_starttls(self.starttls)
            .with_sni(self.sni_hostname.clone())
            .test_all()
            .await?;
        Ok(VulnerabilityResult {
            vuln_type: VulnerabilityType::StarttlsInjection,
            vulnerable: result.vulnerable,
            not_executed: false,
            inconclusive: result.inconclusive,
            details: result.details.join("; "),
            cve: Some("CVE-2011-0411".to_string()),
            cwe: Some("CWE-294".to_string()),
            severity: vulnerability_severity(result.vulnerable, Severity::Medium),
        })
    }

    pub async fn test_rc4(&self) -> Result<VulnerabilityResult> {
        let (supported, inconclusive) =
            crate::vulnerabilities::cipher_probe::probe_supported_suites(
                &self.target,
                super::cipher_checks::RC4_CIPHER_SUITES,
                super::cipher_checks::WEAK_CIPHER_PROBE_PROTOCOLS,
                crate::vulnerabilities::cipher_probe::CipherProbeOptions {
                    starttls: self.starttls,
                    sni_override: self.sni_hostname.as_deref(),
                    starttls_hostname: self.starttls_hostname.as_deref(),
                    starttls_server_mode: self.starttls_server_mode,
                    refused_protocols: self.refused_protocols(),
                },
            )
            .await;
        Ok(super::cipher_checks::rc4_probe_verdict(
            &supported,
            inconclusive,
        ))
    }

    pub async fn test_null_ciphers(&self) -> Result<VulnerabilityResult> {
        let (supported, inconclusive) =
            crate::vulnerabilities::cipher_probe::probe_supported_suites(
                &self.target,
                super::cipher_checks::NULL_CIPHER_SUITES,
                super::cipher_checks::NULL_CIPHER_PROBE_PROTOCOLS,
                crate::vulnerabilities::cipher_probe::CipherProbeOptions {
                    starttls: self.starttls,
                    sni_override: self.sni_hostname.as_deref(),
                    starttls_hostname: self.starttls_hostname.as_deref(),
                    starttls_server_mode: self.starttls_server_mode,
                    refused_protocols: self.refused_protocols(),
                },
            )
            .await;
        Ok(super::cipher_checks::null_probe_verdict(
            &supported,
            inconclusive,
        ))
    }

    pub async fn test_export_ciphers(&self) -> Result<VulnerabilityResult> {
        let summaries = self.collect_protocol_cipher_summaries().await?;
        Ok(super::cipher_checks::evaluate_export(
            summaries
                .iter()
                .map(|(protocol, summary)| (*protocol, summary)),
        ))
    }

    pub async fn test_poodle_ssl(&self) -> Result<VulnerabilityResult> {
        let protocol_result = self.protocol_tester.test_protocol(Protocol::SSLv3).await?;

        if !protocol_result.supported && !self.target_accepts_tcp().await? {
            return Ok(VulnerabilityResult {
                vuln_type: VulnerabilityType::POODLE,
                vulnerable: false,
                not_executed: false,
                inconclusive: true,
                details: "POODLE SSL test inconclusive - target did not accept TCP connection"
                    .to_string(),
                cve: Some("CVE-2014-3566".to_string()),
                cwe: Some("CWE-310".to_string()),
                severity: Severity::Info,
            });
        }

        Ok(VulnerabilityResult {
            vuln_type: VulnerabilityType::POODLE,
            vulnerable: protocol_result.supported,
            // An SSLv3 probe that could not be determined (e.g. a transport
            // anomaly on a host that still accepts TCP) must not be reported as
            // a definitive "does not support SSLv3".
            not_executed: false,
            inconclusive: protocol_result.inconclusive,
            details: poodle_ssl_details(protocol_result.supported, protocol_result.inconclusive),
            cve: Some("CVE-2014-3566".to_string()),
            cwe: Some("CWE-310".to_string()),
            severity: vulnerability_severity(protocol_result.supported, Severity::High),
        })
    }

    pub async fn test_poodle_variants(&self) -> Result<Vec<VulnerabilityResult>> {
        use crate::vulnerabilities::poodle::PoodleTester;

        let tester = PoodleTester::new(&self.target)
            .with_refused_protocols(self.refused_protocols().to_vec())
            .with_sni(self.sni_hostname.clone())
            .with_starttls(
                self.starttls,
                self.starttls_hostname.clone(),
                self.starttls_server_mode,
            );
        let test_result = tester.test_all_variants().await?;

        Ok(test_result
            .variants
            .into_iter()
            .filter_map(poodle_variant_result)
            .collect())
    }

    pub async fn test_beast(&self) -> Result<VulnerabilityResult> {
        // BEAST vulnerability affects both TLS 1.0 and SSL 3.0 with CBC ciphers
        // Test both protocols for comprehensive vulnerability detection
        let tls10_result = self.protocol_tester.test_protocol(Protocol::TLS10).await?;
        let ssl3_result = self.protocol_tester.test_protocol(Protocol::SSLv3).await?;

        self.test_beast_for_protocol_support(
            tls10_result.supported,
            ssl3_result.supported,
            tls10_result.inconclusive || ssl3_result.inconclusive,
            None,
        )
        .await
    }

    /// TLS 1.1 and TLS 1.2 when probed supported: the higher protocols
    /// whose support makes BEAST "likely mitigated" (testssl.sh `run_beast`).
    async fn beast_higher_protocols(&self) -> Result<Vec<Protocol>> {
        let mut supported = Vec::new();
        for protocol in [Protocol::TLS11, Protocol::TLS12] {
            if self
                .protocol_tester
                .test_protocol(protocol)
                .await?
                .supported
            {
                supported.push(protocol);
            }
        }
        Ok(supported)
    }

    /// [`Self::test_beast`] from a protocol scan already made: only TLS 1.0
    /// and SSL 3.0 suites are enumerated, as BEAST concerns only them. A
    /// version the scan holds no verdict for counts as undetermined.
    pub(super) async fn test_beast_with_protocols(
        &self,
        protocols: &[crate::protocols::ProtocolTestResult],
    ) -> Result<VulnerabilityResult> {
        let support = |protocol| {
            protocols
                .iter()
                .find(|result| result.protocol == protocol)
                .map_or((false, true), |result| {
                    (result.supported, result.inconclusive)
                })
        };
        let (tls10_supported, tls10_unknown) = support(Protocol::TLS10);
        let (ssl3_supported, ssl3_unknown) = support(Protocol::SSLv3);
        let higher_protocols = [Protocol::TLS11, Protocol::TLS12]
            .into_iter()
            .filter(|protocol| support(*protocol).0)
            .collect();
        self.test_beast_for_protocol_support(
            tls10_supported,
            ssl3_supported,
            tls10_unknown || ssl3_unknown,
            Some(higher_protocols),
        )
        .await
    }

    async fn test_beast_for_protocol_support(
        &self,
        tls10_supported: bool,
        ssl3_supported: bool,
        probes_inconclusive: bool,
        higher_protocols: Option<Vec<Protocol>>,
    ) -> Result<VulnerabilityResult> {
        if !tls10_supported && !ssl3_supported {
            if !self.target_accepts_tcp().await? {
                return Ok(VulnerabilityResult {
                    vuln_type: VulnerabilityType::BEAST,
                    vulnerable: false,
                    not_executed: false,
                    inconclusive: true,
                    details: "BEAST test inconclusive - target did not accept TCP connection"
                        .to_string(),
                    cve: Some("CVE-2011-3389".to_string()),
                    cwe: Some("CWE-326".to_string()),
                    severity: Severity::Info,
                });
            }

            // Neither protocol probe reported support; distinguish a definitive
            // "not supported" from an undetermined probe (transport anomaly on a
            // host that still accepts TCP) so the latter is not a clean pass.
            return Ok(VulnerabilityResult {
                vuln_type: VulnerabilityType::BEAST,
                vulnerable: false,
                not_executed: false,
                inconclusive: probes_inconclusive,
                details: if probes_inconclusive {
                    "BEAST test inconclusive - could not determine TLS 1.0 / SSL 3.0 support"
                        .to_string()
                } else {
                    "Server does not support TLS 1.0 or SSL 3.0".to_string()
                },
                cve: Some("CVE-2011-3389".to_string()),
                cwe: Some("CWE-326".to_string()),
                severity: Severity::Info,
            });
        }

        // Get cipher summaries for each supported protocol
        let tls10_summary = if tls10_supported {
            Some(self.protocol_cipher_summary(Protocol::TLS10).await?)
        } else {
            None
        };

        let ssl3_summary = if ssl3_supported {
            Some(self.protocol_cipher_summary(Protocol::SSLv3).await?)
        } else {
            None
        };

        let mut result = super::cipher_checks::evaluate_beast(
            tls10_summary.as_ref(),
            ssl3_summary.as_ref(),
            higher_protocols.as_deref().unwrap_or_default(),
        );
        if result.vulnerable && higher_protocols.is_none() {
            result = super::cipher_checks::evaluate_beast(
                tls10_summary.as_ref(),
                ssl3_summary.as_ref(),
                &self.beast_higher_protocols().await?,
            );
        }

        Ok(apply_beast_cipher_evidence(
            result,
            tls10_summary.as_ref(),
            ssl3_summary.as_ref(),
        ))
    }

    /// Insecure renegotiation (CVE-2009-3555) and client-initiated
    /// renegotiation (CVE-2011-1473), reported as two findings like
    /// testssl.sh and SSL Labs, from one set of renegotiation attempts.
    pub async fn test_renegotiation(&self) -> Result<Vec<VulnerabilityResult>> {
        use crate::protocols::renegotiation::{RenegotiationTester, client_initiated_verdict};

        let tester = RenegotiationTester::new(&self.target)
            .with_sni(self.sni_hostname.clone())
            .with_starttls(
                self.starttls,
                self.starttls_hostname.clone(),
                self.starttls_server_mode,
            );
        let result = tester.test().await?;
        let client_initiated = client_initiated_verdict(&result);

        Ok(vec![
            VulnerabilityResult {
                vuln_type: VulnerabilityType::Renegotiation,
                vulnerable: result.vulnerable,
                not_executed: false,
                inconclusive: result.needs_verification,
                details: result.details,
                cve: Some("CVE-2009-3555".to_string()),
                cwe: Some("CWE-310".to_string()),
                severity: vulnerability_severity(result.vulnerable, Severity::High),
            },
            VulnerabilityResult {
                vuln_type: VulnerabilityType::ClientInitiatedRenegotiation,
                vulnerable: client_initiated.vulnerable,
                not_executed: false,
                inconclusive: client_initiated.inconclusive,
                details: client_initiated.details,
                cve: Some("CVE-2011-1473".to_string()),
                cwe: Some("CWE-400".to_string()),
                severity: vulnerability_severity(client_initiated.vulnerable, Severity::Medium),
            },
        ])
    }

    pub async fn test_tls_fallback(&self) -> Result<VulnerabilityResult> {
        use crate::protocols::fallback_scsv::FallbackScsvTester;

        // The test holds one vulnerability test slot, so it probes one
        // protocol at a time.
        let mut tester = FallbackScsvTester::new(&self.target)
            .with_max_concurrent_probes(1)
            .with_sni(self.sni_hostname.clone())
            .with_starttls(
                self.starttls,
                self.starttls_hostname.clone(),
                self.starttls_server_mode,
            );
        let result = tester.test().await?;

        Ok(VulnerabilityResult {
            vuln_type: VulnerabilityType::TLSFallback,
            vulnerable: result.vulnerable,
            not_executed: false,
            inconclusive: result.inconclusive,
            details: result.details,
            // A missing TLS_FALLBACK_SCSV (RFC 7507) has no CVE of its own;
            // CVE-2014-8730 is the F5/A10 POODLE-TLS padding flaw.
            cve: None,
            cwe: Some("CWE-757".to_string()),
            severity: tls_fallback_severity(result.vulnerable, result.has_tls13_or_higher),
        })
    }

    pub async fn test_compression(&self) -> Result<VulnerabilityResult> {
        use crate::vulnerabilities::crime::CrimeTester;

        let tester = CrimeTester::new(&self.target)
            .with_sni(self.sni_hostname.clone())
            .with_starttls(
                self.starttls,
                self.starttls_hostname.clone(),
                self.starttls_server_mode,
            );
        let result = tester.test().await?;

        Ok(VulnerabilityResult {
            vuln_type: VulnerabilityType::CRIME,
            vulnerable: result.vulnerable,
            not_executed: false,
            inconclusive: result.inconclusive,
            details: result.details,
            cve: Some("CVE-2012-4929".to_string()),
            cwe: Some("CWE-310".to_string()),
            severity: vulnerability_severity(result.vulnerable, Severity::High),
        })
    }

    pub async fn test_heartbleed(&self) -> Result<VulnerabilityResult> {
        use crate::vulnerabilities::heartbleed::HeartbleedTester;

        let tester = HeartbleedTester::new(&self.target)
            .with_sni(self.sni_hostname.clone())
            .with_starttls(
                self.starttls,
                self.starttls_hostname.clone(),
                self.starttls_server_mode,
            );
        let result = tester.test().await?;

        Ok(VulnerabilityResult {
            vuln_type: VulnerabilityType::Heartbleed,
            vulnerable: result.vulnerable,
            // Mark as inconclusive if the test couldn't be performed
            not_executed: false,
            inconclusive: !result.tested,
            details: result.details,
            cve: Some("CVE-2014-0160".to_string()),
            cwe: Some("CWE-119".to_string()),
            severity: vulnerability_severity(result.vulnerable, Severity::Critical),
        })
    }

    pub async fn test_ccs(&self) -> Result<VulnerabilityResult> {
        use crate::vulnerabilities::ccs::CcsInjectionTester;

        let tester = CcsInjectionTester::new(self.target.clone())
            .with_sni(self.sni_hostname.clone())
            .with_starttls(
                self.starttls,
                self.starttls_hostname.clone(),
                self.starttls_server_mode,
            );
        let result = tester.test().await?;

        Ok(VulnerabilityResult {
            vuln_type: VulnerabilityType::CCSInjection,
            vulnerable: result.vulnerable,
            not_executed: false,
            inconclusive: result.status.is_inconclusive(),
            details: result.details,
            cve: Some("CVE-2014-0224".to_string()),
            cwe: Some("CWE-310".to_string()),
            severity: vulnerability_severity(result.vulnerable, Severity::High),
        })
    }

    pub async fn test_ticketbleed(&self) -> Result<VulnerabilityResult> {
        use crate::vulnerabilities::ticketbleed::TicketbleedTester;

        let tester = TicketbleedTester::new(self.target.clone())
            .with_sni(self.sni_hostname.clone())
            .with_starttls(
                self.starttls,
                self.starttls_hostname.clone(),
                self.starttls_server_mode,
            );
        let result = tester.test().await?;

        Ok(VulnerabilityResult {
            vuln_type: VulnerabilityType::Ticketbleed,
            vulnerable: result.vulnerable,
            not_executed: false,
            inconclusive: result.inconclusive,
            details: result.details,
            cve: Some("CVE-2016-9244".to_string()),
            cwe: Some("CWE-200".to_string()),
            severity: vulnerability_severity(result.vulnerable, Severity::High),
        })
    }

    pub async fn test_robot(&self) -> Result<VulnerabilityResult> {
        use crate::vulnerabilities::robot::{RobotStatus, RobotTester};

        let tester = RobotTester::new(self.target.clone())
            .with_sni(self.sni_hostname.clone())
            .with_starttls(
                self.starttls,
                self.starttls_hostname.clone(),
                self.starttls_server_mode,
            );
        let result = tester.test().await?;
        let potential_exposure = matches!(result.status, RobotStatus::WeakOracle);

        Ok(VulnerabilityResult {
            vuln_type: VulnerabilityType::ROBOT,
            vulnerable: result.vulnerable || potential_exposure,
            not_executed: false,
            inconclusive: matches!(
                result.status,
                RobotStatus::Inconclusive | RobotStatus::WeakOracle
            ),
            details: result.details,
            cve: Some(crate::vulnerabilities::robot::ROBOT_CVES.to_string()),
            cwe: Some("CWE-203".to_string()),
            severity: robot_severity(result.vulnerable, potential_exposure),
        })
    }

    pub async fn test_breach(&self) -> Result<VulnerabilityResult> {
        use crate::vulnerabilities::breach::BreachTester;

        let tester = BreachTester::new(self.target.clone())
            .with_sni(self.sni_hostname.clone())
            .with_http_request_options(self.http_user_agent.as_deref(), &self.http_extra_headers)
            .with_starttls(self.starttls);
        let result = tester.test().await?;

        Ok(VulnerabilityResult {
            vuln_type: VulnerabilityType::BREACH,
            vulnerable: result.potential_exposure,
            not_executed: false,
            inconclusive: result.inconclusive || result.potential_exposure,
            details: result.details,
            cve: Some("CVE-2013-3587".to_string()),
            cwe: Some("CWE-200".to_string()),
            severity: vulnerability_severity(result.potential_exposure, Severity::Medium),
        })
    }

    pub async fn test_sweet32(&self) -> Result<VulnerabilityResult> {
        use crate::vulnerabilities::sweet32::Sweet32Tester;

        let tester = Sweet32Tester::new(self.target.clone())
            .with_refused_protocols(self.refused_protocols().to_vec())
            .with_sni(self.sni_hostname.clone())
            .with_starttls(
                self.starttls,
                self.starttls_hostname.clone(),
                self.starttls_server_mode,
            );
        let result = tester.test().await?;

        Ok(VulnerabilityResult {
            vuln_type: VulnerabilityType::SWEET32,
            vulnerable: result.vulnerable,
            not_executed: false,
            inconclusive: result.inconclusive,
            details: result.details,
            cve: Some("CVE-2016-2183".to_string()),
            cwe: Some("CWE-327".to_string()),
            severity: vulnerability_severity(result.vulnerable, Severity::Medium),
        })
    }

    pub async fn test_freak(&self) -> Result<VulnerabilityResult> {
        use crate::vulnerabilities::freak::FreakTester;

        let tester = FreakTester::new(self.target.clone())
            .with_refused_protocols(self.refused_protocols().to_vec())
            .with_sni(self.sni_hostname.clone())
            .with_starttls(
                self.starttls,
                self.starttls_hostname.clone(),
                self.starttls_server_mode,
            );
        let result = tester.test().await?;

        Ok(VulnerabilityResult {
            vuln_type: VulnerabilityType::FREAK,
            vulnerable: result.vulnerable,
            not_executed: false,
            inconclusive: result.inconclusive,
            details: result.details,
            cve: Some("CVE-2015-0204".to_string()),
            cwe: Some("CWE-327".to_string()),
            severity: vulnerability_severity(result.vulnerable, Severity::High),
        })
    }

    pub async fn test_logjam(&self) -> Result<VulnerabilityResult> {
        use crate::vulnerabilities::logjam::LogjamTester;

        let tester = LogjamTester::new(self.target.clone())
            .with_refused_protocols(self.refused_protocols().to_vec())
            .with_sni(self.sni_hostname.clone())
            .with_starttls(
                self.starttls,
                self.starttls_hostname.clone(),
                self.starttls_server_mode,
            );
        let result = tester.test().await?;
        let severity = result.severity();
        // A size of 0 is a group the TLS library refused before reading it.
        if let Some(bits) = result.weak_dh_bits.filter(|bits| *bits > 0) {
            self.logjam_dh_group.get_or_init(|| {
                crate::protocols::intolerance::DhGroupSize::Measured {
                    bits: bits as usize,
                }
            });
        }

        Ok(VulnerabilityResult {
            vuln_type: VulnerabilityType::LOGJAM,
            vulnerable: result.vulnerable,
            not_executed: false,
            inconclusive: result.inconclusive,
            details: result.details,
            cve: Some("CVE-2015-4000".to_string()),
            cwe: Some("CWE-326".to_string()),
            severity,
        })
    }

    pub async fn test_lucky13(&self) -> Result<VulnerabilityResult> {
        use crate::vulnerabilities::lucky13::Lucky13Tester;

        let tester = Lucky13Tester::new(self.target.clone())
            .with_refused_protocols(self.refused_protocols().to_vec())
            .with_sni(self.sni_hostname.clone())
            .with_starttls(
                self.starttls,
                self.starttls_hostname.clone(),
                self.starttls_server_mode,
            );
        let result = tester.test().await?;

        Ok(VulnerabilityResult {
            vuln_type: VulnerabilityType::LUCKY13,
            vulnerable: result.vulnerable || result.partially_vulnerable,
            not_executed: false,
            inconclusive: result.inconclusive || result.partially_vulnerable,
            details: result.details,
            cve: Some("CVE-2013-0169".to_string()),
            cwe: Some("CWE-208".to_string()),
            severity: lucky13_severity(result.vulnerable, result.partially_vulnerable),
        })
    }

    pub async fn test_early_data(&self) -> Result<VulnerabilityResult> {
        use crate::vulnerabilities::early_data::EarlyDataTester;

        let tester = EarlyDataTester::new(&self.target)
            .with_sni(self.sni_hostname.clone())
            .with_starttls(
                self.starttls,
                self.starttls_hostname.clone(),
                self.starttls_server_mode,
            );
        let mut result = tester.test().await?;
        if result.inconclusive && !result.supports_early_data && !self.offers_tls13().await {
            // 0-RTT exists only in TLS 1.3; the rustls probe cannot reach a
            // legacy-only server, so its failure there is not "unknown".
            result.inconclusive = false;
            result.details =
                "Not vulnerable - TLS 1.3 not offered, so 0-RTT / early data does not apply"
                    .to_string();
        }

        Ok(VulnerabilityResult {
            vuln_type: VulnerabilityType::EarlyDataReplay,
            vulnerable: result.vulnerable,
            not_executed: false,
            inconclusive: result.inconclusive,
            details: result.details,
            cve: None,
            cwe: Some("CWE-294".to_string()),
            severity: vulnerability_severity(result.vulnerable, Severity::Medium),
        })
    }

    /// Whether TLS 1.3 may be offered: false only when the protocol probe
    /// shows conclusively that it is not.
    async fn offers_tls13(&self) -> bool {
        match self.protocol_tester.test_protocol(Protocol::TLS13).await {
            Ok(tls13) => tls13.supported || tls13.inconclusive,
            Err(error) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "vulnerability.early_data.tls13_probe_failed", error_code = error.observability_code(), "TLS 1.3 support probe failed; 0-RTT result stays inconclusive");
                true
            }
        }
    }

    pub async fn test_padding_oracle_2016(&self) -> Result<VulnerabilityResult> {
        use crate::vulnerabilities::padding_oracle_2016::PaddingOracle2016Tester;

        let tester = PaddingOracle2016Tester::new(&self.target)
            .with_refused_protocols(self.refused_protocols().to_vec())
            .with_sni(self.sni_hostname.clone())
            .with_starttls(
                self.starttls,
                self.starttls_hostname.clone(),
                self.starttls_server_mode,
            );
        let result = tester.test().await?;

        if !result.cbc_supported && !self.target_accepts_tcp().await? {
            return Ok(VulnerabilityResult {
                vuln_type: VulnerabilityType::PaddingOracle2016,
                vulnerable: false,
                not_executed: false,
                inconclusive: true,
                details: "CVE-2016-2107 test inconclusive - target did not accept TCP connection"
                    .to_string(),
                cve: Some("CVE-2016-2107".to_string()),
                cwe: Some("CWE-203".to_string()),
                severity: Severity::Info,
            });
        }

        Ok(padding_oracle_2016_result(result))
    }

    pub async fn test_opossum(&self) -> Result<VulnerabilityResult> {
        use crate::vulnerabilities::opossum::OpossumTester;

        // Opossum (CVE-2025-49812) probes the cleartext HTTP port (80) of the
        // scanned addresses for an RFC 2817 `Upgrade: TLS/1.x`; it is reported
        // vulnerable only when that upgrade is accepted.
        let tester = OpossumTester::new(self.target.clone())
            .with_sni(self.sni_hostname.clone())
            .with_starttls(self.starttls);
        let result = tester.test().await?;

        let severity = vulnerability_severity(result.vulnerable, Severity::Medium);
        Ok(VulnerabilityResult {
            vuln_type: VulnerabilityType::Opossum,
            vulnerable: result.vulnerable,
            not_executed: false,
            inconclusive: result.inconclusive,
            details: result.details,
            cve: Some("CVE-2025-49812".to_string()),
            cwe: Some("CWE-287".to_string()),
            severity,
        })
    }

    pub async fn test_grease(&self) -> Result<VulnerabilityResult> {
        use crate::vulnerabilities::grease::GreaseTester;

        let tester = GreaseTester::new(self.target.clone())
            .with_sni(self.sni_hostname.clone())
            .with_starttls(
                self.starttls,
                self.starttls_hostname.clone(),
                self.starttls_server_mode,
            );
        let result = tester.test().await?;

        let details = grease_details(result.details, result.issues);

        // GREASE intolerance (RFC 8701) is a protocol-ossification /
        // interoperability robustness concern — an intolerant server may break
        // when future TLS values are deployed — not a security vulnerability.
        // Reporting it as `vulnerable` mislabels hardened servers (e.g. Google,
        // which tolerates most GREASE but rejected the combined probe) and
        // inflates the vulnerability count. Surface it informationally instead
        // (Info severity + details), never as a vulnerable verdict.
        Ok(VulnerabilityResult {
            vuln_type: VulnerabilityType::GREASE,
            vulnerable: false,
            not_executed: false,
            inconclusive: result.inconclusive || !result.direct_grease_test_performed,
            details,
            cve: None,
            cwe: Some("CWE-436".to_string()),
            severity: Severity::Info,
        })
    }

    pub async fn test_winshock(&self) -> Result<VulnerabilityResult> {
        use crate::vulnerabilities::winshock::WinshockTester;

        let tester = WinshockTester::new(self.target.clone())
            .with_sni(self.sni_hostname.clone())
            .with_starttls(
                self.starttls,
                self.starttls_hostname.clone(),
                self.starttls_server_mode,
            );
        let result = tester.test().await?;

        // MS14-066 cannot be confirmed remotely without exploiting it: the
        // check only clears servers that prove they are not an affected
        // Schannel build and leaves the rest inconclusive, never vulnerable.
        Ok(VulnerabilityResult {
            vuln_type: VulnerabilityType::Winshock,
            vulnerable: false,
            not_executed: false,
            inconclusive: result.inconclusive,
            details: result.details,
            cve: Some("CVE-2014-6321".to_string()),
            cwe: Some("CWE-119".to_string()),
            severity: Severity::Info,
        })
    }

    async fn collect_protocol_cipher_summaries(
        &self,
    ) -> Result<Vec<(Protocol, crate::ciphers::tester::ProtocolCipherSummary)>> {
        // A target that refuses TCP has no suite to enumerate: one refused
        // connect says so instead of hundreds of refused cipher probes (each
        // about 2 s on Windows, which retries a refused SYN). Any other
        // connect outcome is no evidence, so the enumeration runs and reports
        // its own probe failures.
        if matches!(self.target_accepts_tcp().await, Ok(false)) {
            #[rustfmt::skip]
            tracing::debug!(event_name = "vulnerability.cipher_enumeration.target_refused_tcp", outcome = "no_cipher_evidence", "Target refused TCP; skipping the cipher enumeration");
            return Ok(Vec::new());
        }
        let mut summaries = Vec::new();
        for protocol in Protocol::all() {
            let cipher_summary = self.protocol_cipher_summary(protocol).await?;
            summaries.push((protocol, cipher_summary));
        }

        Ok(summaries)
    }

    async fn target_accepts_tcp(&self) -> Result<bool> {
        let addr = crate::utils::target_addrs::first_socket_addr(&self.target)?;
        let connected = crate::utils::network::connect_with_timeout(
            addr,
            crate::constants::DEFAULT_CONNECT_TIMEOUT,
            None,
        )
        .await
        .map(drop);
        target_acceptance(connected)
    }
}

/// A refused connection is a closed target; any other connect error is not
/// evidence either way and is returned to the caller.
fn target_acceptance(connected: Result<()>) -> Result<bool> {
    match connected {
        Ok(()) => Ok(true),
        Err(crate::TlsError::ConnectionRefused { .. }) => Ok(false),
        Err(error) => Err(error),
    }
}

fn padding_oracle_2016_result(
    result: crate::vulnerabilities::padding_oracle_2016::PaddingOracle2016Result,
) -> VulnerabilityResult {
    VulnerabilityResult {
        vuln_type: VulnerabilityType::PaddingOracle2016,
        vulnerable: result.vulnerable,
        not_executed: false,
        inconclusive: result.inconclusive,
        details: result.details,
        cve: Some("CVE-2016-2107".to_string()),
        cwe: Some("CWE-203".to_string()),
        severity: vulnerability_severity(result.vulnerable, Severity::High),
    }
}

fn vulnerability_severity(vulnerable: bool, confirmed_severity: Severity) -> Severity {
    if vulnerable {
        confirmed_severity
    } else {
        Severity::Info
    }
}

fn poodle_ssl_details(supported: bool, inconclusive: bool) -> String {
    if supported {
        "Server supports SSLv3, vulnerable to POODLE attack".to_string()
    } else if inconclusive {
        "POODLE SSL test inconclusive - could not determine SSLv3 support".to_string()
    } else {
        "Server does not support SSLv3".to_string()
    }
}

fn apply_beast_cipher_evidence(
    mut result: VulnerabilityResult,
    tls10_summary: Option<&crate::ciphers::tester::ProtocolCipherSummary>,
    ssl3_summary: Option<&crate::ciphers::tester::ProtocolCipherSummary>,
) -> VulnerabilityResult {
    if !result.vulnerable {
        let has_legacy_cipher_evidence = [tls10_summary, ssl3_summary]
            .into_iter()
            .flatten()
            .any(super::cipher_checks::summary_has_cipher_evidence);

        if !has_legacy_cipher_evidence {
            result.inconclusive = true;
            result.details =
                "BEAST test inconclusive - no successful TLS 1.0/SSL 3.0 cipher enumeration results"
                    .to_string();
        }
    }
    result
}

fn robot_severity(vulnerable: bool, potential_exposure: bool) -> Severity {
    if vulnerable {
        Severity::High
    } else {
        vulnerability_severity(potential_exposure, Severity::Medium)
    }
}

fn lucky13_severity(vulnerable: bool, partially_vulnerable: bool) -> Severity {
    if vulnerable {
        Severity::Medium
    } else if partially_vulnerable {
        Severity::Low
    } else {
        Severity::Info
    }
}

fn grease_details(mut details: Vec<String>, issues: Vec<String>) -> String {
    if details.is_empty() && issues.is_empty() {
        "No GREASE issues observed".to_string()
    } else {
        details.extend(issues);
        details.join("; ")
    }
}

fn tls_fallback_severity(vulnerable: bool, has_tls13_or_higher: bool) -> Severity {
    if vulnerable {
        if has_tls13_or_higher {
            Severity::Medium
        } else {
            Severity::High
        }
    } else {
        Severity::Info
    }
}

fn poodle_variant_result(
    variant_result: crate::vulnerabilities::poodle::PoodleVariantResult,
) -> Option<VulnerabilityResult> {
    use crate::vulnerabilities::poodle::PoodleVariant;

    let (vuln_type, vulnerable_severity) = match variant_result.variant {
        PoodleVariant::ZombiePoodle => (VulnerabilityType::ZombiePoodle, Severity::High),
        PoodleVariant::GoldenDoodle => (VulnerabilityType::GoldenDoodle, Severity::High),
        PoodleVariant::SleepingPoodle => (VulnerabilityType::SleepingPoodle, Severity::Medium),
        PoodleVariant::OpenSsl0Length => (VulnerabilityType::OpenSsl0Length, Severity::High),
        PoodleVariant::SslV3 | PoodleVariant::Tls => return None,
    };
    let severity = vulnerability_severity(variant_result.vulnerable, vulnerable_severity);

    Some(VulnerabilityResult {
        vuln_type,
        vulnerable: variant_result.vulnerable,
        // Keep the explicit probe outcome; its details text is not a reliable status source.
        not_executed: false,
        inconclusive: variant_result.inconclusive,
        details: variant_result.details,
        cve: Some(variant_result.variant.cve().to_string()),
        cwe: Some("CWE-310".to_string()),
        severity,
    })
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "checks_tests.rs"]
mod tests;

#[cfg(test)]
mod production_coverage_tests {
    use super::*;
    use crate::utils::test_support::localhost_target;
    use crate::vulnerabilities::test_support::spawn_dummy_server;

    #[tokio::test]
    async fn beast_with_open_target_and_rejected_legacy_probes_skips_cipher_enumeration() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("fixture listener should bind");
        let addr = listener.local_addr().expect("fixture address should exist");
        let _pacer = crate::utils::test_support::fast_backend_pacer(addr);
        let server = tokio::spawn(async move {
            // A hello the fixture resets is probed again after the
            // (fast) cooldown, so it keeps accepting.
            loop {
                let (socket, _) = listener.accept().await.expect("fixture should accept");
                drop(socket);
            }
        });
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            addr.port(),
            vec![addr.ip()],
        )
        .expect("fixture target should be valid");

        let result = VulnerabilityScanner::new(target)
            .test_beast()
            .await
            .expect("BEAST check should classify rejected probes");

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
    async fn beast_collects_ssl3_ciphers_when_only_ssl3_is_supported() {
        let addr = spawn_dummy_server(256).await;
        let result = VulnerabilityScanner::new(localhost_target(addr.port()))
            .test_beast_for_protocol_support(false, true, true, None)
            .await
            .expect("SSL 3.0 cipher enumeration should be classified");

        assert!(!result.vulnerable);
    }

    #[tokio::test]
    async fn beast_confirms_a_tls10_server_limited_to_3des_cbc() {
        use crate::vulnerabilities::test_support::offered_cipher_suites;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Accepts only TLS_RSA_WITH_3DES_EDE_CBC_SHA, which the recommended
        // cipher set omits, and answers every other probe with an alert.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("fixture listener should bind");
        let addr = listener.local_addr().expect("fixture address should exist");
        let (stop, mut stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            loop {
                let (mut socket, _) = tokio::select! {
                    accepted = listener.accept() => accepted.expect("fixture should accept"),
                    _ = &mut stopped => break,
                };
                tokio::spawn(async move {
                    let mut hello = vec![0; 16_384];
                    let read = socket.read(&mut hello).await.unwrap_or(0);
                    let response = if read > 44 && offered_cipher_suites(&hello).contains(&0x000a) {
                        let mut body = vec![0x03, 0x01];
                        body.extend_from_slice(&[0; 32]);
                        body.extend_from_slice(&[0x00, 0x00, 0x0a, 0x00]);
                        let mut handshake = vec![0x02, 0x00, 0x00, body.len() as u8];
                        handshake.extend_from_slice(&body);
                        let mut record = vec![0x16, 0x03, 0x01, 0x00, handshake.len() as u8];
                        record.extend_from_slice(&handshake);
                        record
                    } else {
                        vec![0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x28]
                    };
                    let _ = socket.write_all(&response).await;
                });
            }
        });

        let result = VulnerabilityScanner::new(localhost_target(addr.port()))
            .test_beast_for_protocol_support(true, false, false, None)
            .await
            .expect("TLS 1.0 cipher enumeration should be classified");

        assert!(result.vulnerable, "{}", result.details);
        assert!(!result.inconclusive);
        // TLS 1.1/1.2 probes get alerts: no higher protocol mitigates.
        assert_eq!(result.severity, Severity::Medium);
        stop.send(()).expect("fixture should still be running");
        server.await.expect("fixture should stop cleanly");
    }

    #[tokio::test]
    async fn padding_oracle_returns_its_probe_result_when_tcp_is_open() {
        let addr = spawn_dummy_server(256).await;
        let result = VulnerabilityScanner::new(localhost_target(addr.port()))
            .test_padding_oracle_2016()
            .await
            .expect("open target should return the padding-oracle probe result");

        assert!(!result.vulnerable);
    }

    #[test]
    fn target_acceptance_preserves_non_refusal_errors() {
        let result = target_acceptance(Err(crate::TlsError::Other(
            "synthetic network error".to_string(),
        )));

        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("synthetic network error")
        );
    }
}
