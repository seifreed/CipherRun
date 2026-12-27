// Compliance checkers - Rule evaluation logic

use crate::Result;
use crate::application::ScanAssessment;
use crate::application::assessment::suite_backend_note;
use crate::certificates::revocation::RevocationStatus;
use crate::certificates::signature_algorithm::signature_algorithm_matches;
use crate::certificates::validator::parse_cert_date;
use crate::compliance::{Rule, Severity, Violation};
use crate::protocols::Protocol;
use crate::scanner::CertificateAnalysisResult;
use chrono::Utc;
use std::str::FromStr;

/// Compliance checker for evaluating rules against scan results
pub struct ComplianceChecker;

impl ComplianceChecker {
    /// Check protocol version compliance
    pub fn check_protocols(rule: &Rule, results: &ScanAssessment) -> Result<Vec<Violation>> {
        let mut violations = Vec::new();

        for protocol in Self::protocols_accepted_on_any_backend(results) {
            let protocol_name = protocol.to_string();
            let accepted_evidence = Self::accepted_protocol_evidence(results, protocol);

            // Check if protocol is in denied list
            if Self::protocol_list_matches(&rule.denied, &protocol_name, protocol) {
                violations.push(Violation {
                    violation_type: "Prohibited Protocol".to_string(),
                    description: format!(
                        "{} is prohibited by this compliance framework",
                        protocol_name
                    ),
                    evidence: accepted_evidence,
                    severity: Severity::Critical,
                });
            }
            // Check if protocol is NOT in allowed list (when allow list is specified)
            else if !rule.allowed.is_empty()
                && !Self::protocol_list_matches(&rule.allowed, &protocol_name, protocol)
            {
                violations.push(Violation {
                    violation_type: "Non-Compliant Protocol".to_string(),
                    description: format!("{} is not in the allowed protocol list", protocol_name),
                    evidence: accepted_evidence,
                    severity: Severity::High,
                });
            }
        }

        // A prohibited protocol whose probe failed is not shown to be off:
        // report it as a warning rather than passing the rule silently.
        let accepted = Self::protocols_accepted_on_any_backend(results);
        for result in &results.protocols {
            let protocol_name = result.protocol.to_string();
            if result.inconclusive
                && !accepted.contains(&result.protocol)
                && Self::protocol_list_matches(&rule.denied, &protocol_name, result.protocol)
            {
                violations.push(Violation {
                    violation_type: "Unverified Prohibited Protocol".to_string(),
                    description: format!(
                        "{protocol_name} is prohibited, but whether the server accepts it could not be determined"
                    ),
                    evidence: format!("The {protocol_name} probe was inconclusive"),
                    severity: Severity::Medium,
                });
            }
        }

        // Check that at least one allowed protocol is supported, on every
        // backend of a multi-IP target: the aggregate marks TLS 1.2/1.3
        // supported only when every backend accepts them, so a fleet whose
        // backends each accept an allowed protocol, but not the same one
        // (TLS 1.2-only beside TLS 1.3-only), was reported as accepting none.
        if !rule.allowed.is_empty() {
            let offers_allowed = |protocols: &[crate::protocols::ProtocolTestResult]| {
                protocols.iter().any(|p| {
                    p.supported
                        && Self::protocol_list_matches(
                            &rule.allowed,
                            &p.protocol.to_string(),
                            p.protocol,
                        )
                })
            };
            let lacking: Vec<Option<&str>> = if results.backend_protocols.is_empty() {
                (!offers_allowed(&results.protocols))
                    .then_some(None)
                    .into_iter()
                    .collect()
            } else {
                results
                    .backend_protocols
                    .iter()
                    .filter(|(_, protocols)| !offers_allowed(protocols))
                    .map(|(backend, _)| Some(backend.as_str()))
                    .collect()
            };
            for backend in lacking {
                let prefix = backend.map_or(String::new(), |ip| format!("Backend {ip}: "));
                violations.push(Violation {
                    violation_type: "Missing Required Protocol".to_string(),
                    description: format!(
                        "{prefix}None of the required protocols are supported: {}",
                        rule.allowed.join(", ")
                    ),
                    evidence: format!("{prefix}No allowed protocol found in scan results"),
                    severity: Severity::High,
                });
            }
        }

        // Every required protocol must be supported, on every backend of a
        // multi-IP target (each judged on its own rows and named, since the
        // aggregate cannot say which backend lacks it). An inconclusive probe
        // cannot prove support either, so it fails the requirement too, with
        // evidence saying support is unknown.
        for required in &rule.required_protocols {
            let lacking: Vec<(Option<&str>, String)> = if results.backend_protocols.is_empty() {
                Self::required_protocol_gap(required, &results.protocols)
                    .map(|evidence| (None, evidence))
                    .into_iter()
                    .collect()
            } else {
                results
                    .backend_protocols
                    .iter()
                    .filter_map(|(ip, protocols)| {
                        Self::required_protocol_gap(required, protocols)
                            .map(|evidence| (Some(ip.as_str()), evidence))
                    })
                    .collect()
            };
            for (backend, evidence) in lacking {
                let prefix = backend.map_or(String::new(), |ip| format!("Backend {ip}: "));
                violations.push(Violation {
                    violation_type: "Missing Required Protocol".to_string(),
                    description: format!("{prefix}{required} must be supported"),
                    evidence: format!("{prefix}{evidence}"),
                    severity: Severity::High,
                });
            }
        }

        Ok(violations)
    }

    /// Why `protocols` (one backend's rows, or a single-address scan's)
    /// fail to show `required` is supported, or `None` when they do.
    fn required_protocol_gap(
        required: &str,
        protocols: &[crate::protocols::ProtocolTestResult],
    ) -> Option<String> {
        let rows: Vec<_> = protocols
            .iter()
            .filter(|p| {
                Self::protocol_list_matches(
                    &[required.to_string()],
                    &p.protocol.to_string(),
                    p.protocol,
                )
            })
            .collect();
        if rows.iter().any(|p| p.supported) {
            None
        } else if rows.iter().any(|p| p.inconclusive) {
            Some(format!("Support for {required} could not be determined"))
        } else {
            Some(format!("Server does not accept {required} connections"))
        }
    }

    /// "Server accepts <protocol> connections", naming the backends that do
    /// when only some backends of a multi-IP target accept it.
    fn accepted_protocol_evidence(results: &ScanAssessment, protocol: Protocol) -> String {
        let accepting: Vec<String> = results
            .backend_protocols
            .iter()
            .filter(|(_, protocols)| {
                protocols
                    .iter()
                    .any(|row| row.protocol == protocol && row.supported)
            })
            .map(|(ip, _)| ip.to_string())
            .collect();
        if accepting.is_empty() || accepting.len() == results.backend_protocols.len() {
            format!("Server accepts {protocol} connections")
        } else {
            format!(
                "Server accepts {protocol} connections on backend {}",
                accepting.join(", ")
            )
        }
    }

    /// Protocols the server accepts on at least one backend.
    ///
    /// A multi-IP scan aggregates `protocols` conservatively (a protocol is
    /// `supported` only when every address accepts it), so a legacy protocol
    /// left enabled on one backend is visible only through
    /// `any_supported_protocols`. A prohibited protocol on any backend is a
    /// compliance failure, the same rule the policy engine applies.
    fn protocols_accepted_on_any_backend(results: &ScanAssessment) -> Vec<Protocol> {
        let mut accepted: Vec<Protocol> = results
            .protocols
            .iter()
            .filter(|result| result.supported)
            .map(|result| result.protocol)
            .collect();
        for protocol in &results.any_supported_protocols {
            if !accepted.contains(protocol) {
                accepted.push(*protocol);
            }
        }
        accepted
    }

    fn protocol_list_matches(list: &[String], protocol_name: &str, protocol: Protocol) -> bool {
        list.iter().any(|configured| {
            configured.eq_ignore_ascii_case(protocol_name)
                || configured
                    .parse::<Protocol>()
                    .is_ok_and(|configured_protocol| configured_protocol == protocol)
        })
    }

    /// Cipher summaries in protocol order, so violations come out in the
    /// same order on every run (HashMap iteration order is random).
    fn ciphers_in_protocol_order(
        results: &ScanAssessment,
    ) -> Vec<(&Protocol, &crate::ciphers::tester::ProtocolCipherSummary)> {
        let mut ciphers: Vec<_> = results.ciphers.iter().collect();
        ciphers.sort_by_key(|(protocol, _)| **protocol);
        ciphers
    }

    /// Accepted protocols whose cipher suites the rules cannot fully see.
    /// No suite found for an accepted protocol (every probe failed, the
    /// enumeration errored or was not run) leaves the suites unknown, so a
    /// cipher rule fails closed; probes that failed next to accepted suites
    /// may hide a suite and are a warning, like the rating's
    /// "incomplete data" warning.
    fn cipher_coverage_violations(results: &ScanAssessment) -> Vec<Violation> {
        if !results.collected.ciphers {
            return vec![Violation {
                violation_type: "Cipher Suites Not Enumerated".to_string(),
                description:
                    "Cipher suites were not evaluated: the scan did not enumerate cipher suites"
                        .to_string(),
                evidence: "Cipher suite enumeration was not part of the scan (--no-ciphersuites)"
                    .to_string(),
                severity: Severity::High,
            }];
        }
        let mut violations = Vec::new();
        let mut accepted = Self::protocols_accepted_on_any_backend(results);
        accepted.sort();
        for protocol in accepted {
            if protocol == Protocol::QUIC {
                continue;
            }
            let summary = results.ciphers.get(&protocol);
            let failed_probes = summary.map_or(0, |summary| summary.failed_probes);
            if summary.is_none_or(|summary| summary.supported_ciphers.is_empty()) {
                violations.push(Violation {
                    violation_type: "Cipher Suites Not Enumerated".to_string(),
                    description: format!(
                        "{protocol} is accepted but its cipher suites could not be enumerated"
                    ),
                    evidence: if failed_probes > 0 {
                        format!("{failed_probes} cipher probe(s) failed and none succeeded")
                    } else {
                        format!("No {protocol} cipher suite in the scan results")
                    },
                    severity: Severity::High,
                });
            } else if failed_probes > 0 {
                violations.push(Violation {
                    violation_type: "Cipher Enumeration Incomplete".to_string(),
                    description: format!("{protocol} cipher list may be incomplete"),
                    evidence: format!("{failed_probes} cipher probe(s) failed"),
                    severity: Severity::Medium,
                });
            }
        }
        violations
    }

    /// Check cipher suite compliance
    pub fn check_ciphers(rule: &Rule, results: &ScanAssessment) -> Result<Vec<Violation>> {
        // Preference-only rules are advisory; a rule that allows or denies
        // suites cannot pass on suites it never saw.
        let constrains_suites = !rule.allowed.is_empty()
            || !rule.allowed_patterns.is_empty()
            || !rule.denied.is_empty()
            || !rule.denied_patterns.is_empty();
        let mut violations = if constrains_suites {
            Self::cipher_coverage_violations(results)
        } else {
            Vec::new()
        };

        for (protocol, cipher_summary) in Self::ciphers_in_protocol_order(results) {
            let suite_note = |iana_name: &str| {
                suite_backend_note(&results.backend_ciphers, *protocol, iana_name)
            };
            for cipher in &cipher_summary.supported_ciphers {
                let cipher_name = &cipher.iana_name;
                let openssl_name = &cipher.openssl_name;

                // Check denied patterns
                if rule.matches_denied_pattern(cipher_name)
                    || rule.matches_denied_pattern(openssl_name)
                {
                    violations.push(Violation {
                        violation_type: "Prohibited Cipher Suite".to_string(),
                        description: format!(
                            "Weak or prohibited cipher suite detected for {}",
                            protocol
                        ),
                        evidence: format!(
                            "{cipher_name} ({openssl_name}){}",
                            suite_note(cipher_name)
                        ),
                        severity: Severity::Critical,
                    });
                } else if rule.is_denied(cipher_name) || rule.is_denied(openssl_name) {
                    // Check if cipher is explicitly denied (only if not already caught by pattern)
                    violations.push(Violation {
                        violation_type: "Prohibited Cipher Suite".to_string(),
                        description: format!("Explicitly prohibited cipher for {}", protocol),
                        evidence: format!(
                            "{cipher_name} ({openssl_name}){}",
                            suite_note(cipher_name)
                        ),
                        severity: Severity::Critical,
                    });
                } else {
                    let fails_allowed_list = !rule.allowed.is_empty()
                        && !rule.is_allowed(cipher_name)
                        && !rule.is_allowed(openssl_name);
                    let fails_allowed_patterns = !rule.allowed_patterns.is_empty()
                        && !rule.matches_allowed_pattern(cipher_name)
                        && !rule.matches_allowed_pattern(openssl_name);

                    // Emit one violation only when the cipher is rejected by every configured list.
                    // A cipher accepted by either allowed or allowed_patterns is compliant.
                    let should_violate = match (fails_allowed_list, fails_allowed_patterns) {
                        (true, true) => true,
                        (true, false) if rule.allowed_patterns.is_empty() => true,
                        (false, true) if rule.allowed.is_empty() => true,
                        _ => false,
                    };

                    if should_violate {
                        violations.push(Violation {
                            violation_type: "Non-Compliant Cipher Suite".to_string(),
                            description: format!(
                                "Cipher not in allowed list or patterns for {}",
                                protocol
                            ),
                            evidence: format!(
                                "{cipher_name} ({openssl_name}){}",
                                suite_note(cipher_name)
                            ),
                            severity: Severity::High,
                        });
                    }
                }
            }
        }

        // Preferred patterns are advisory: when a rule expresses a cipher
        // preference and the server offers ciphers but none match it, emit a
        // Medium-severity violation (which the engine maps to a Warning, not a
        // Fail) so compliant-but-not-preferred configurations are surfaced
        // without breaking compliance.
        // A client can land on any backend of a multi-IP target, so each
        // backend must offer a preferred suite of its own: the aggregate
        // holds every suite any backend offers.
        if !rule.preferred_patterns.is_empty() {
            for prefix in Self::backends_without_preferred_suite(rule, results) {
                violations.push(Violation {
                    violation_type: "Preferred Cipher Suites Not Used".to_string(),
                    description: format!(
                        "{prefix}Server offers no cipher suite matching the preferred set"
                    ),
                    evidence: format!(
                        "{prefix}Preferred patterns: {}",
                        rule.preferred_patterns.join(", ")
                    ),
                    severity: Severity::Medium,
                });
            }
        }

        Ok(violations)
    }

    /// The finding prefix ("Backend <ip>: " on a multi-IP target, empty
    /// otherwise) of every backend that offers cipher suites, none of them
    /// matching the rule's preferred patterns.
    fn backends_without_preferred_suite(rule: &Rule, results: &ScanAssessment) -> Vec<String> {
        let scopes: Vec<_> = if results.backend_ciphers.is_empty() {
            vec![(String::new(), &results.ciphers)]
        } else {
            results
                .backend_ciphers
                .iter()
                .map(|(ip, ciphers)| (format!("Backend {ip}: "), ciphers))
                .collect()
        };
        scopes
            .into_iter()
            .filter(|(_, ciphers)| {
                let mut suites = ciphers
                    .values()
                    .flat_map(|summary| &summary.supported_ciphers)
                    .peekable();
                suites.peek().is_some()
                    && !suites.any(|cipher| {
                        rule.matches_preferred_pattern(&cipher.iana_name)
                            || rule.matches_preferred_pattern(&cipher.openssl_name)
                    })
            })
            .map(|(prefix, _)| prefix)
            .collect()
    }

    fn missing_certificate_violation() -> Violation {
        Violation {
            violation_type: "Missing Certificate".to_string(),
            description: "No certificate information available".to_string(),
            evidence: "Certificate analysis was not performed".to_string(),
            severity: Severity::High,
        }
    }

    /// The leaf and the intermediates a client verifies on the issuance
    /// path, each with the label its evidence carries. A weak intermediate key
    /// or a SHA-1 intermediate signature weakens the path exactly like the
    /// leaf's (CA/B Forum BRs 6.1.5 and 7.1.3.2 apply to every CA
    /// certificate), so frameworks judge them all; self-issued roots are left
    /// out since trust in them comes from the store.
    fn verified_certificates(
        analysis: &CertificateAnalysisResult,
    ) -> Option<Vec<(String, crate::certificates::parser::CertificateInfo)>> {
        analysis.chain.leaf()?;
        let path = analysis.verified_path();
        Some(
            path.into_iter()
                .enumerate()
                .map(|(index, cert)| (certificate_label(index, &cert), cert))
                .collect(),
        )
    }

    /// Check certificate key size compliance
    pub fn check_key_size(rule: &Rule, results: &ScanAssessment) -> Result<Vec<Violation>> {
        if rule.min_rsa_bits.is_none() && rule.min_ecc_bits.is_none() {
            return Ok(Vec::new());
        }

        // Without the leaf certificate (or its key size) the minimum cannot be
        // verified: fail closed like check_cert_validation instead of passing.
        Ok(Self::judge_served_chains(results, &|analysis| {
            let mut violations = Vec::new();
            let Some(certificates) = Self::verified_certificates(analysis) else {
                return vec![Self::missing_certificate_violation()];
            };
            for (label, cert) in &certificates {
                Self::check_certificate_key_size(rule, label, cert, &mut violations);
            }
            violations
        }))
    }

    /// Violations `judge` finds in the displayed chain, then those it finds
    /// only in a chain another backend served, prefixed with that backend's
    /// address. No displayed chain is a missing certificate.
    fn judge_served_chains(
        results: &ScanAssessment,
        judge: &dyn Fn(&CertificateAnalysisResult) -> Vec<Violation>,
    ) -> Vec<Violation> {
        let Some(displayed) = results.certificate_chain.as_ref() else {
            return vec![Self::missing_certificate_violation()];
        };
        let mut found = judge(displayed);
        let mut violations = found.clone();
        for (prefix, analysis) in results.other_certificate_chains() {
            for violation in judge(analysis) {
                if found.iter().any(|seen| {
                    seen.violation_type == violation.violation_type
                        && seen.description == violation.description
                        && seen.evidence == violation.evidence
                }) {
                    continue;
                }
                found.push(violation.clone());
                violations.push(Violation {
                    description: format!("{prefix}: {}", violation.description),
                    evidence: format!("{prefix}: {}", violation.evidence),
                    ..violation
                });
            }
        }
        violations
    }

    fn check_certificate_key_size(
        rule: &Rule,
        label: &str,
        cert: &crate::certificates::parser::CertificateInfo,
        violations: &mut Vec<Violation>,
    ) {
        use crate::certificates::parser::PublicKeyFamily;
        // A Debian OpenSSL weak key (CVE-2008-0166) has a published private
        // key, so it gives no effective strength whatever its size (PCI DSS
        // strong cryptography needs 112 bits; NIST SP 800-57 Part 1 forbids
        // using a compromised key).
        if cert.debian_weak_key == Some(true) {
            violations.push(Violation {
                violation_type: "Compromised Key".to_string(),
                description: format!(
                    "{label} key is a Debian OpenSSL weak key (CVE-2008-0166): its private key is public"
                ),
                evidence: format!("{label} key is listed in Debian's openssl-blacklist"),
                severity: Severity::Critical,
            });
            return;
        }
        // DSA (finite-field) keys share RSA's size thresholds (NIST SP 800-57
        // Part 1 Table 2), so `min_rsa_bits` applies to them too.
        // ML-DSA, SLH-DSA and composite ML-DSA are approved signature
        // algorithms (FIPS 204/205) with fixed parameter sets: no size rule.
        // A key of no recognised type cannot be shown to meet the minimum,
        // so it fails closed like an unknown size.
        let (kind, minimum) = match PublicKeyFamily::of(&cert.public_key_algorithm) {
            PublicKeyFamily::Rsa => ("RSA", rule.min_rsa_bits),
            PublicKeyFamily::Dsa => ("DSA", rule.min_rsa_bits),
            PublicKeyFamily::EllipticCurve => ("ECC", rule.min_ecc_bits),
            PublicKeyFamily::PostQuantum => return,
            // check_key_size only gets here when the rule sets a minimum.
            PublicKeyFamily::Other => {
                violations.push(Violation {
                    violation_type: "Unrecognized Key Type".to_string(),
                    description: format!(
                        "{label} key type is not recognised, so its strength could not be verified"
                    ),
                    evidence: format!("{label} uses a {} key", cert.public_key_algorithm),
                    severity: Severity::High,
                });
                return;
            }
        };

        let Some(key_size) = cert.public_key_size else {
            violations.push(Violation {
                violation_type: "Unknown Key Size".to_string(),
                description: format!("{label} key size could not be determined"),
                evidence: format!("{} key with unknown size", cert.public_key_algorithm),
                severity: Severity::High,
            });
            return;
        };
        if let Some(minimum) = minimum
            && u32::try_from(key_size).unwrap_or(u32::MAX) < minimum
        {
            violations.push(Violation {
                violation_type: "Insufficient Key Size".to_string(),
                description: format!(
                    "{label} {kind} key size {key_size} bits is below minimum required {minimum} bits"
                ),
                evidence: format!("{label} uses {key_size}-bit {kind} key"),
                severity: Severity::High,
            });
        }
    }

    /// Check signature algorithm compliance
    pub fn check_signature(rule: &Rule, results: &ScanAssessment) -> Result<Vec<Violation>> {
        if rule.allowed.is_empty() && rule.denied.is_empty() {
            return Ok(Vec::new());
        }

        // `leaf_only` judges the server certificate alone, as Mozilla's
        // `certificate_signatures` does: an RSA-signed intermediate above an
        // ECDSA-signed leaf meets the profile.
        let judged = if rule.leaf_only.unwrap_or(false) {
            1
        } else {
            usize::MAX
        };
        Ok(Self::judge_served_chains(results, &|analysis| {
            let Some(certificates) = Self::verified_certificates(analysis) else {
                return vec![Self::missing_certificate_violation()];
            };
            certificates
                .iter()
                .take(judged)
                .filter_map(|(label, cert)| {
                    Self::certificate_signature_violation(rule, label, cert)
                })
                .collect()
        }))
    }

    /// Check the leaf certificate's key type (`allowed` / `denied`: `ecdsa`,
    /// `rsa`, `dsa`, `ed25519`, ...) and, for ECDSA keys, its curve
    /// (`allowed_curves`), like Mozilla's `certificate_types` and
    /// `certificate_curves`. Intermediates are not judged: the profile
    /// constrains the server's own key.
    pub fn check_key_type(rule: &Rule, results: &ScanAssessment) -> Result<Vec<Violation>> {
        if rule.allowed.is_empty() && rule.denied.is_empty() && rule.allowed_curves.is_empty() {
            return Ok(Vec::new());
        }
        Ok(Self::judge_served_chains(results, &|analysis| {
            let Some(leaf) = analysis.chain.leaf() else {
                return vec![Self::missing_certificate_violation()];
            };
            Self::leaf_key_type_violation(rule, leaf)
                .into_iter()
                .collect()
        }))
    }

    fn leaf_key_type_violation(
        rule: &Rule,
        leaf: &crate::certificates::parser::CertificateInfo,
    ) -> Option<Violation> {
        let key_type = certificate_key_type(&leaf.public_key_algorithm);
        if rule.is_denied(&key_type) {
            return Some(Violation {
                violation_type: "Prohibited Key Type".to_string(),
                description: format!("Certificate key type {key_type} is prohibited"),
                evidence: format!("Certificate uses a {} key", leaf.public_key_algorithm),
                severity: Severity::High,
            });
        }
        if !rule.allowed.is_empty() && !rule.is_allowed(&key_type) {
            return Some(Violation {
                violation_type: "Non-Compliant Key Type".to_string(),
                description: format!(
                    "Certificate key type {key_type} is not in the allowed list: {}",
                    rule.allowed.join(", ")
                ),
                evidence: format!("Certificate uses a {} key", leaf.public_key_algorithm),
                severity: Severity::High,
            });
        }
        if key_type != "ecdsa" || rule.allowed_curves.is_empty() {
            return None;
        }
        let allowed = rule.allowed_curves.join(", ");
        match crate::certificates::parser::public_key::ec_named_curve(&leaf.der_bytes) {
            Some(curve)
                if rule
                    .allowed_curves
                    .iter()
                    .any(|allowed| allowed.trim().eq_ignore_ascii_case(&curve)) =>
            {
                None
            }
            Some(curve) => Some(Violation {
                violation_type: "Non-Compliant Curve".to_string(),
                description: format!(
                    "Certificate curve {curve} is not in the allowed list: {allowed}"
                ),
                evidence: format!("Certificate key uses curve {curve}"),
                severity: Severity::High,
            }),
            None => Some(Violation {
                violation_type: "Unknown Curve".to_string(),
                description: format!(
                    "Certificate curve could not be determined, so it cannot be shown to be one of: {allowed}"
                ),
                evidence: "Certificate EC parameters could not be read".to_string(),
                severity: Severity::High,
            }),
        }
    }

    /// A denied signature algorithm is High; one merely outside the allowed
    /// list is Medium unless the rule sets `not_allowed_severity`. A denied
    /// algorithm is not reported twice.
    fn certificate_signature_violation(
        rule: &Rule,
        label: &str,
        cert: &crate::certificates::parser::CertificateInfo,
    ) -> Option<Violation> {
        let algorithm = &cert.signature_algorithm;
        if rule
            .denied
            .iter()
            .any(|denied| signature_algorithm_matches(denied, algorithm))
        {
            return Some(Violation {
                violation_type: "Prohibited Signature Algorithm".to_string(),
                description: format!("{label} uses prohibited signature algorithm: {algorithm}"),
                evidence: format!("{label} signature algorithm: {algorithm}"),
                severity: Severity::High,
            });
        }

        let is_allowed = rule.allowed.is_empty()
            || rule
                .allowed
                .iter()
                .any(|allowed| signature_algorithm_matches(allowed, algorithm));
        (!is_allowed).then(|| Violation {
            violation_type: "Non-Compliant Signature Algorithm".to_string(),
            description: format!("{label} signature algorithm not in allowed list: {algorithm}"),
            evidence: format!("{label} signature algorithm: {algorithm}"),
            severity: rule.not_allowed_severity.unwrap_or(Severity::Medium),
        })
    }

    /// Check forward secrecy compliance
    ///
    /// `required` makes every suite without forward secrecy a High violation
    /// and, like other suite constraints, fails closed when suites were not
    /// enumerated. `preferred` is advisory, like `preferred_patterns`: such
    /// suites are a Medium violation (a warning) and missing suites are not
    /// judged, for sources that only recommend ephemeral key exchange.
    pub fn check_forward_secrecy(rule: &Rule, results: &ScanAssessment) -> Result<Vec<Violation>> {
        let mut violations = Vec::new();

        let required = rule.required.unwrap_or(false);
        let severity = if required {
            Severity::High
        } else if rule.preferred.unwrap_or(false) {
            Severity::Medium
        } else {
            return Ok(violations);
        };
        if required {
            violations.extend(Self::cipher_coverage_violations(results));
        }

        for (protocol, cipher_summary) in Self::ciphers_in_protocol_order(results) {
            let protocol_bucket_is_tls13 =
                *protocol == Protocol::TLS13 || cipher_summary.protocol == Protocol::TLS13;

            // Collect all ciphers without forward secrecy for this protocol
            let non_fs_ciphers: Vec<_> = cipher_summary
                .supported_ciphers
                .iter()
                .filter(|cipher| {
                    let iana_name = cipher.iana_name.to_ascii_uppercase();
                    let openssl_name = cipher.openssl_name.to_ascii_uppercase();

                    // TLS 1.3 ciphers (e.g. TLS_AES_128_GCM_SHA256) inherently
                    // require forward secrecy by protocol design — no key-exchange
                    // algorithm appears in the name.
                    let is_tls13_cipher = protocol_bucket_is_tls13
                        || matches!(Protocol::from_str(&cipher.protocol), Ok(Protocol::TLS13))
                        || iana_name.starts_with("TLS_AES_")
                        || iana_name.starts_with("TLS_CHACHA20_");
                    let has_fs = is_tls13_cipher
                        || iana_name.contains("_ECDHE_")
                        || iana_name.contains("_DHE_")
                        || openssl_name.starts_with("ECDHE-")
                        || openssl_name.starts_with("DHE-");
                    !has_fs
                })
                .collect();

            // Only create one violation per protocol, listing all non-FS ciphers
            if !non_fs_ciphers.is_empty() {
                let cipher_list: Vec<String> = non_fs_ciphers
                    .iter()
                    .map(|c| {
                        let note =
                            suite_backend_note(&results.backend_ciphers, *protocol, &c.iana_name);
                        format!("{}{note}", c.iana_name)
                    })
                    .collect();

                violations.push(Violation {
                    violation_type: "Missing Forward Secrecy".to_string(),
                    description: format!(
                        "{} cipher suite(s) without forward secrecy enabled for {}",
                        non_fs_ciphers.len(),
                        protocol
                    ),
                    // Backend notes contain commas, so a list naming backends
                    // separates its suites with semicolons.
                    evidence: format!(
                        "Non-FS ciphers: {}",
                        cipher_list.join(if cipher_list.iter().any(|c| c.contains(' ')) {
                            "; "
                        } else {
                            ", "
                        })
                    ),
                    severity,
                });
            }
        }

        Ok(violations)
    }

    /// Check certificate validation compliance
    pub fn check_cert_validation(rule: &Rule, results: &ScanAssessment) -> Result<Vec<Violation>> {
        // No certificate analysis available: any certificate requirement is
        // unsatisfiable, so a missing measurement must fail closed rather than
        // silently pass.
        let requires_certificate = rule.require_valid_chain.unwrap_or(false)
            || rule.require_unexpired.unwrap_or(false)
            || rule.require_hostname_match.unwrap_or(false)
            || rule.require_revocation_check.unwrap_or(false);
        if !requires_certificate {
            return Ok(Vec::new());
        }
        Ok(Self::judge_served_chains(results, &|analysis| {
            Self::chain_validation_violations(rule, analysis)
        }))
    }

    fn chain_validation_violations(
        rule: &Rule,
        cert_analysis: &CertificateAnalysisResult,
    ) -> Vec<Violation> {
        let mut violations = Vec::new();
        let validation = &cert_analysis.validation;

        // Check if valid chain is required
        if rule.require_valid_chain.unwrap_or(false) && !validation.trust_chain_valid {
            violations.push(Violation {
                violation_type: "Invalid Certificate Chain".to_string(),
                description: "Certificate chain validation failed".to_string(),
                evidence: "Trust chain is not valid".to_string(),
                severity: Severity::Critical,
            });
        }

        // Check if unexpired certificate is required
        if rule.require_unexpired.unwrap_or(false) && !validation.not_expired {
            violations.push(Violation {
                violation_type: "Expired Certificate".to_string(),
                description: "Certificate has expired".to_string(),
                evidence: "Certificate is past its expiration date".to_string(),
                severity: Severity::Critical,
            });
        }

        // Check if hostname match is required
        if rule.require_hostname_match.unwrap_or(false) && !validation.hostname_match {
            violations.push(Violation {
                violation_type: "Hostname Mismatch".to_string(),
                description: "Certificate hostname does not match".to_string(),
                evidence: hostname_mismatch_evidence(cert_analysis),
                severity: Severity::High,
            });
        }

        // A revoked certificate fails. A status the scan could not confirm
        // (not checked, unknown to the responder, lookup error) does not show
        // the certificate is revoked, so it is a warning, like an
        // inconclusive probe of a prohibited protocol.
        if rule.require_revocation_check.unwrap_or(false) {
            match cert_analysis.revocation.as_ref() {
                Some(revocation) if revocation.status == RevocationStatus::Good => {}
                Some(revocation) if revocation.status == RevocationStatus::Revoked => {
                    violations.push(Violation {
                        violation_type: "Revoked Certificate".to_string(),
                        description: "Certificate has been revoked".to_string(),
                        evidence: revocation.summary(),
                        severity: Severity::Critical,
                    });
                }
                Some(revocation) => {
                    violations.push(Violation {
                        violation_type: "Unverified Revocation Status".to_string(),
                        description: "Whether the certificate is revoked could not be determined"
                            .to_string(),
                        evidence: revocation.summary(),
                        severity: Severity::Medium,
                    });
                }
                None => {
                    violations.push(Violation {
                        violation_type: "Missing Revocation Status".to_string(),
                        description: "Certificate revocation status is unavailable".to_string(),
                        evidence: "Revocation was not checked (run with --phone-out)".to_string(),
                        severity: Severity::Medium,
                    });
                }
            }
        }
        violations
    }

    /// Check certificate expiration (early warning)
    pub fn check_cert_expiration(rule: &Rule, results: &ScanAssessment) -> Result<Vec<Violation>> {
        let Some(max_days) = rule.max_days_until_expiration else {
            return Ok(Vec::new());
        };
        // Expiry is judged once the certificate is there; its absence is
        // reported by check_cert_validation.
        if results.certificate_chain.is_none() {
            return Ok(Vec::new());
        }
        Ok(Self::judge_served_chains(results, &|analysis| {
            Self::leaf_expiring_soon(max_days, analysis)
                .into_iter()
                .collect()
        }))
    }

    fn leaf_expiring_soon(
        max_days: i64,
        cert_analysis: &CertificateAnalysisResult,
    ) -> Option<Violation> {
        let leaf_cert = cert_analysis.chain.leaf()?;
        // Parse the certificate's not_after date and compute days remaining.
        let not_after = parse_cert_date(&leaf_cert.not_after)?;
        let now = Utc::now();
        let days_until_expiry = (not_after - now).num_days();

        // Only warn about expiring-soon certs; already-expired certs are handled
        // by check_cert_validation (require_unexpired) to avoid duplicate Critical violations.
        (now <= not_after && days_until_expiry <= max_days).then(|| Violation {
            violation_type: "Certificate Expiring Soon".to_string(),
            description: format!(
                "Certificate expires in {} days (threshold: {} days)",
                days_until_expiry, max_days
            ),
            evidence: format!("Certificate expires: {}", leaf_cert.not_after),
            severity: Severity::Medium,
        })
    }

    /// Check that the server accepts one of the required key exchange
    /// groups. Groups that were not enumerated cannot show it, so the rule
    /// fails closed.
    pub fn check_key_exchange_groups(
        rule: &Rule,
        results: &ScanAssessment,
    ) -> Result<Vec<Violation>> {
        if rule.required_groups.is_empty() {
            return Ok(Vec::new());
        }
        let required = rule.required_groups.join(", ");
        // A multi-IP aggregate holds the weakest-PQC backend's groups only,
        // so every backend must accept a required group on its own.
        let scopes: Vec<_> = if results.backend_key_exchange_groups.is_empty() {
            vec![(String::new(), results.key_exchange_groups.as_ref())]
        } else {
            results
                .backend_key_exchange_groups
                .iter()
                .map(|(ip, groups)| (format!("Backend {ip}: "), groups.as_ref()))
                .collect()
        };
        Ok(scopes
            .into_iter()
            .filter_map(|(prefix, groups)| {
                Self::required_group_violation(rule, &required, groups).map(|violation| Violation {
                    description: format!("{prefix}{}", violation.description),
                    ..violation
                })
            })
            .collect())
    }

    /// The violation of one server (or backend) whose groups `enumeration`
    /// holds, `None` when it accepts a required group.
    fn required_group_violation(
        rule: &Rule,
        required: &str,
        enumeration: Option<&crate::protocols::groups::GroupEnumerationResult>,
    ) -> Option<Violation> {
        let Some(enumeration) = enumeration.filter(|enumeration| enumeration.measured) else {
            return Some(Violation {
                violation_type: "Key Exchange Groups Not Enumerated".to_string(),
                description: format!(
                    "Support for {required} could not be determined: key exchange groups were not enumerated"
                ),
                evidence: "No key exchange group measurement in the scan results".to_string(),
                severity: Severity::High,
            });
        };
        let supported: Vec<&str> = enumeration
            .groups
            .iter()
            .filter(|group| group.supported)
            .map(|group| group.name.as_str())
            .collect();
        if supported.iter().any(|name| {
            rule.required_groups
                .iter()
                .any(|required| required.trim().eq_ignore_ascii_case(name))
        }) {
            return None;
        }
        Some(Violation {
            violation_type: "Required Key Exchange Group Missing".to_string(),
            description: format!("The server accepts none of: {required}"),
            evidence: if supported.is_empty() {
                "No supported key exchange group was found".to_string()
            } else {
                format!("Supported groups: {}", supported.join(", "))
            },
            severity: Severity::High,
        })
    }

    /// The finite-field DH group the server sends with its DHE suites
    /// (`dh_group`, the smallest across backends) against `min_dh_bits`. A
    /// smaller group fails; a group the scan could not measure is a warning,
    /// like an inconclusive probe; no DHE suite accepted means no group.
    pub fn check_dh_group_size(rule: &Rule, results: &ScanAssessment) -> Result<Vec<Violation>> {
        use crate::protocols::intolerance::DhGroupSize;
        let Some(min_bits) = rule.min_dh_bits else {
            return Ok(Vec::new());
        };
        Ok(match &results.dh_group {
            Some(DhGroupSize::Measured { bits }) if *bits < min_bits as usize => vec![Violation {
                violation_type: "Weak DH Parameters".to_string(),
                description: format!(
                    "DHE suites use a {bits}-bit DH group, below the {min_bits}-bit minimum"
                ),
                evidence: format!("DH group: {bits} bits"),
                severity: Severity::High,
            }],
            Some(DhGroupSize::Undetermined { reason }) => vec![Violation {
                violation_type: "DH Group Size Not Measured".to_string(),
                description: format!(
                    "The server accepts DHE suites, but the size of its DH group could not be measured, so it is not shown to meet the {min_bits}-bit minimum"
                ),
                evidence: format!("DH group not measured: {reason}"),
                severity: Severity::Medium,
            }],
            Some(DhGroupSize::Measured { .. }) | None => Vec::new(),
        })
    }

    /// Check for known vulnerabilities
    pub fn check_vulnerabilities(_rule: &Rule, results: &ScanAssessment) -> Result<Vec<Violation>> {
        let mut violations = Vec::new();
        if !results.collected.vulnerabilities {
            // The vulnerability phase ran no check (the target stopped
            // answering before it): as for checks it left unrun, a warning.
            violations.push(Violation {
                violation_type: "Vulnerability Checks Not Executed".to_string(),
                description:
                    "The vulnerability checks were not run, so the server is not shown free of them"
                        .to_string(),
                evidence: "The scan's vulnerability phase could not complete".to_string(),
                severity: Severity::Medium,
            });
        }

        for vuln in &results.vulnerabilities {
            // Only confirmed vulnerabilities constitute a compliance violation.
            // An inconclusive finding (e.g. a remote timing oracle the scanner
            // could not confirm) is surfaced in the scan's vulnerability section
            // but must not hard-fail compliance on unconfirmed evidence — the
            // same rule the grade applies (see rating::scoring).
            if vuln.vulnerable && !vuln.inconclusive {
                let severity = match vuln.severity {
                    crate::vulnerabilities::Severity::Critical => Severity::Critical,
                    crate::vulnerabilities::Severity::High => Severity::High,
                    crate::vulnerabilities::Severity::Medium => Severity::Medium,
                    crate::vulnerabilities::Severity::Low => Severity::Low,
                    crate::vulnerabilities::Severity::Info => Severity::Info,
                };

                violations.push(Violation {
                    violation_type: format!("Vulnerability: {:?}", vuln.vuln_type),
                    description: vuln.details.clone(),
                    evidence: vuln
                        .cve
                        .clone()
                        .unwrap_or_else(|| format!("{:?}", vuln.vuln_type)),
                    severity,
                });
            }
        }

        // A check that never ran (the target stopped answering first) is
        // input the scan did not collect: not a pass. It warns, as an
        // inconclusive probe of a prohibited protocol does.
        let not_run: Vec<String> = results
            .vulnerabilities
            .iter()
            .filter(|vuln| vuln.status() == crate::vulnerabilities::FindingStatus::NotExecuted)
            .map(|vuln| format!("{:?}", vuln.vuln_type))
            .collect();
        if !not_run.is_empty() {
            violations.push(Violation {
                violation_type: "Vulnerability Checks Not Executed".to_string(),
                description: format!(
                    "{} vulnerability check(s) were not run, so the server is not shown free of them",
                    not_run.len()
                ),
                evidence: format!("Not run: {}", not_run.join(", ")),
                severity: Severity::Medium,
            });
        }

        Ok(violations)
    }
}

/// The leaf's subjectAltName entries the target name was matched against.
/// Browsers and RFC 9525 never fall back to the subject CN, so it is not
/// offered as a name the certificate covers.
fn hostname_mismatch_evidence(cert_analysis: &CertificateAnalysisResult) -> String {
    match cert_analysis.chain.leaf().map(|leaf| leaf.san.as_slice()) {
        Some(san) if !san.is_empty() => format!(
            "Target hostname is not in the certificate subjectAltName ({}); the subject CN is not used",
            san.join(", ")
        ),
        _ => "Certificate has no subjectAltName, and the subject CN is not used for hostname matching"
            .to_string(),
    }
}

/// "Certificate" for the leaf, "Intermediate CA certificate '<subject>'" above it.
/// Key type names as Mozilla's `certificate_types` uses them: `ecdsa` for
/// id-ecPublicKey keys, `rsa` for RSA (and RSASSA-PSS) keys, `dsa`, and the
/// lowercased algorithm name for everything else (`ed25519`, `ml-dsa-65`,
/// ...).
fn certificate_key_type(public_key_algorithm: &str) -> String {
    use crate::certificates::parser::PublicKeyFamily;
    let name = public_key_algorithm.to_ascii_lowercase();
    match PublicKeyFamily::of(public_key_algorithm) {
        PublicKeyFamily::Rsa => "rsa".to_string(),
        PublicKeyFamily::Dsa => "dsa".to_string(),
        PublicKeyFamily::EllipticCurve
            if !["ed25519", "ed448", "x25519", "x448"]
                .iter()
                .any(|edwards| name.contains(edwards)) =>
        {
            "ecdsa".to_string()
        }
        _ => name,
    }
}

fn certificate_label(index: usize, cert: &crate::certificates::parser::CertificateInfo) -> String {
    if index == 0 {
        "Certificate".to_string()
    } else {
        format!("Intermediate CA certificate '{}'", cert.subject)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "checker_tests.rs"]
mod tests;
