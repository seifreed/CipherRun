// SSL Labs Scoring System - Calculate component scores
// Based on: https://github.com/ssllabs/research/wiki/SSL-Server-Rating-Guide
// Version 2009r (May 2025)
//
// ## SSL Labs Compatibility Mode
//
// This implementation aligns with SSL Labs grading methodology:
//
// ### TLS 1.3 Requirement
// - **Without TLS 1.3, the OVERALL grade and protocol grade are capped at A-**
// - This matches SSL Labs policy: "This server does not support TLS 1.3" → caps grade at A-
//
// ### Score Ranges
// - A:  80-100 (A- when capped, e.g. without TLS 1.3; A+ via HSTS)
// - B:  65-79  (good - adequate security)
// - C:  50-64  (fair - mediocre security)
// - D:  35-49  (poor - weak security)
// - E:  20-34  (poor - very weak security)
// - F:  0-19   (failing - critical security issues)
// - T:  Certificate not trusted
// - M:  Certificate name mismatch
//
// ### A+ (HSTS bonus)
// - No score earns A+ on its own. As in SSL Labs, an A with no warnings is
//   raised to A+ when the server sends HTTP Strict Transport Security with a
//   max-age of at least 180 days (15552000 s). See `apply_hsts_bonus`.
//
// ### Category scores (guide tables 3-5, see `category_scores`)
// - Protocol: (best + worst protocol) / 2; SSL 2.0 0 ... TLS 1.2/1.3 100
// - Key exchange: weakest of certificate key, DH parameters and groups
// - Cipher: (strongest + weakest cipher) / 2; 0, <128 20, <256 80, 256 100
//
// ### Component Weights (SSL Labs Official)
// - Protocol:      30%
// - Key Exchange:  30%
// - Cipher:        40%
// - Certificate:   Not included in overall score (but causes T/M grade overrides)
//
// ### Instant Failures
// - SSLv2 support → Score 0 (grade F)
// - NULL ciphers → Score 0 (grade F)
// - EXPORT ciphers → Score 0 (grade F)
// - Anonymous (unauthenticated) key exchange → Score 0 (grade F)
// - Debian OpenSSL weak certificate key (CVE-2008-0166) → Score 0 (grade F)
// - Cipher suites weaker than 112 bits (DES, RC2/RC4 below 112) → grade F
// - Certificate expired → Grade T
// - Certificate hostname mismatch → Grade M
// - Certificate trust chain invalid → Grade T
//
// ### Vulnerability Impact Changes (2025)
// - **TLS_FALLBACK_SCSV no longer impacts grading** (as of version 2009r)
// - Only critical vulnerabilities (Heartbleed, DROWN, ROBOT, etc.) cause instant F
//
// ### License
// Copyright (C) 2025 Marc Rivero López (@seifreed)
// Licensed under GPL-3.0
//

use crate::certificates::validator::ValidationResult;
use crate::ciphers::tester::ProtocolCipherSummary;
use crate::protocols::{Protocol, ProtocolTestResult};
use crate::vulnerabilities::VulnerabilityResult;
use std::collections::HashMap;

use super::category_scores::{self, KeyExchangeSizes};
use super::grader::Grade;
use serde::{Deserialize, Serialize};

/// Rating result with detailed scores
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RatingResult {
    pub grade: Grade,
    pub score: u8, // 0-100
    pub certificate_score: u8,
    pub protocol_score: u8,
    pub key_exchange_score: u8,
    pub cipher_strength_score: u8,
    pub warnings: Vec<String>,
}

/// Shortest HSTS max-age (180 days, in seconds) that SSL Labs accepts for A+.
pub const APLUS_MIN_HSTS_MAX_AGE: u64 = 15_552_000;

/// SSL Labs rating calculator
pub struct RatingCalculator;

impl RatingCalculator {
    /// Raise an A with no warnings to A+ when the server sends HSTS with a
    /// max-age of at least [`APLUS_MIN_HSTS_MAX_AGE`], following SSL Labs.
    ///
    /// `hsts_max_age` is the max-age of the HSTS header served for the
    /// scanned host, or `None` when the header is missing or the HTTP headers
    /// were not collected; then no "+" is awarded. Any other grade (A-, a
    /// capped grade, T, M, Unverified) or any warning keeps the grade as is.
    pub fn apply_hsts_bonus(rating: &mut RatingResult, hsts_max_age: Option<u64>) {
        let long_hsts = hsts_max_age.is_some_and(|max_age| max_age >= APLUS_MIN_HSTS_MAX_AGE);
        if rating.grade == Grade::A && rating.warnings.is_empty() && long_hsts {
            rating.grade = Grade::APlus;
        }
    }

    /// SSL Labs DH caps (rating guide 2009i, 2009j) from the DH group the
    /// scan measured: below 1024 bits grades F, below 2048 bits caps at B.
    /// A group that could not be measured adds a warning (withholding A+)
    /// but no cap. A confirmed Logjam finding whose cap is at least as strict
    /// (see `ssl_labs_vulnerability_grading`) already graded the group, so it
    /// is not graded twice; a "not vulnerable" Logjam result, or a weak-group
    /// one (B) next to an insecure measured group, still lets the measured
    /// group cap. A confirmed Logjam finding stands in for a group this probe
    /// could not measure; a "not vulnerable" one does not, since a group of
    /// 1024 to 2047 bits that is not a common prime is not Logjam. Only
    /// lowers a letter grade: F, T, M and Unverified are kept.
    pub fn apply_dh_group_cap(
        rating: &mut RatingResult,
        dh_group: Option<&crate::protocols::intolerance::DhGroupSize>,
        vulnerabilities: &[VulnerabilityResult],
    ) {
        use crate::protocols::intolerance::{DhGroupSize, MIN_STRONG_DH_BITS};
        let is_logjam = |vuln: &&VulnerabilityResult| {
            vuln.vuln_type == crate::vulnerabilities::VulnerabilityType::LOGJAM
        };
        // Strictest cap a confirmed Logjam finding already applied.
        let logjam_cap = vulnerabilities
            .iter()
            .filter(is_logjam)
            .filter(|vuln| {
                vuln.status() == crate::vulnerabilities::FindingStatus::ConfirmedVulnerable
            })
            .filter_map(|vuln| ssl_labs_vulnerability_grading(vuln.vuln_type, vuln.severity).cap())
            .min();
        let (cap, warning) = match dh_group {
            Some(DhGroupSize::Undetermined { .. }) if logjam_cap.is_some() => return,
            Some(DhGroupSize::Measured { bits }) if *bits < 1024 => (
                Grade::F,
                format!("Insecure DH parameters ({bits} bits) - grade F"),
            ),
            Some(DhGroupSize::Measured { bits }) if *bits < MIN_STRONG_DH_BITS => (
                Grade::B,
                format!("Weak DH parameters ({bits} bits) - grade capped at B"),
            ),
            Some(DhGroupSize::Undetermined { .. }) => (
                Grade::APlus,
                "DH parameter size could not be measured - grade based on incomplete data"
                    .to_string(),
            ),
            Some(DhGroupSize::Measured { .. }) | None => return,
        };
        if logjam_cap.is_some_and(|logjam_cap| logjam_cap <= cap) {
            return;
        }
        if rating.grade > cap {
            rating.grade = cap;
            rating.score = rating.score.min(cap.max_score());
        }
        rating.warnings.push(warning);
        if matches!(rating.grade, Grade::T | Grade::M | Grade::Unverified) {
            qualify_grade_warnings(&mut rating.warnings);
        }
    }

    /// Rating without measured key sizes: the key exchange score then
    /// follows only from the suites (anonymous, export). See
    /// [`Self::calculate_with_key_sizes`].
    pub fn calculate(
        protocols: &[ProtocolTestResult],
        ciphers: &HashMap<Protocol, ProtocolCipherSummary>,
        certificate: Option<&ValidationResult>,
        vulnerabilities: &[VulnerabilityResult],
    ) -> RatingResult {
        Self::calculate_with_key_sizes(
            protocols,
            ciphers,
            certificate,
            vulnerabilities,
            &KeyExchangeSizes::default(),
        )
    }

    /// Calculate overall rating. The category scores follow the SSL Labs
    /// SSL Server Rating Guide tables; `key_sizes` feeds its key exchange
    /// table (certificate key, DH parameters, key exchange groups).
    pub fn calculate_with_key_sizes(
        protocols: &[ProtocolTestResult],
        ciphers: &HashMap<Protocol, ProtocolCipherSummary>,
        certificate: Option<&ValidationResult>,
        vulnerabilities: &[VulnerabilityResult],
        key_sizes: &KeyExchangeSizes,
    ) -> RatingResult {
        // Calculate individual scores
        let certificate_score = Self::calculate_certificate_score(certificate);
        let protocol_score = category_scores::protocol_score(protocols);
        let key_exchange_score = category_scores::key_exchange_score(ciphers, key_sizes);
        let cipher_strength_score = category_scores::cipher_strength_score(ciphers);

        // SSLv2, NULL/EXPORT ciphers, anonymous key exchange and a Debian
        // weak key grade F whatever the weighted average says (rating guide
        // 2009c and the zero rows of its tables). An untrusted or mismatched certificate
        // still takes precedence (T/M), as in SSL Labs, whose
        // gradeTrustIgnored is then the F.
        let supports_sslv2 = protocols
            .iter()
            .any(|p| p.supported && p.protocol == Protocol::SSLv2);
        let null_or_export = ciphers
            .values()
            .any(|summary| summary.counts.null_ciphers > 0 || summary.counts.export_ciphers > 0);
        let anonymous = ciphers
            .values()
            .flat_map(|summary| &summary.supported_ciphers)
            .any(crate::ciphers::CipherSuite::is_anonymous);
        let unconditional_f: Vec<&str> = [
            (supports_sslv2, "SSLv2 supported"),
            (null_or_export, "NULL or EXPORT ciphers supported"),
            (
                anonymous,
                "Anonymous (unauthenticated) cipher suites supported",
            ),
            (
                key_sizes.debian_weak_key,
                "Certificate key is a Debian OpenSSL weak key (CVE-2008-0166)",
            ),
        ]
        .into_iter()
        .filter_map(|(applies, reason)| applies.then_some(reason))
        .collect();

        // Calculate overall score (weighted average)
        // SSL Labs methodology: Protocol 30%, Key Exchange 30%, Cipher 40%
        // Certificate is NOT included in overall score calculation
        let mut score = category_scores::overall_score(
            protocol_score,
            key_exchange_score,
            cipher_strength_score,
        );

        let mut cipher_caps = protocol_caps(protocols, ciphers);
        cipher_caps.extend(Self::legacy_cipher_caps(protocols, ciphers));
        cipher_caps.extend(certificate_key_cap(certificate));
        cipher_caps.extend(incomplete_chain_cap(certificate));
        for (cap, _) in &cipher_caps {
            score = score.min(cap.max_score());
        }
        // A- has no score band, so its cap (no TLS 1.3) lowers the grade.
        let grade_cap = cipher_caps.iter().map(|(cap, _)| *cap).min();

        // Apply vulnerability penalties (excludes TLS_FALLBACK_SCSV as of 2025)
        let (score_after_vulns, mut warnings) =
            Self::apply_vulnerability_penalties(score, vulnerabilities);
        warnings.extend(
            cipher_caps
                .into_iter()
                .map(|(_, reason)| reason.to_string()),
        );
        warnings.extend(unenumerated_cipher_warnings(ciphers));
        if protocols
            .iter()
            .any(|p| p.inconclusive && !p.supported && p.protocol == Protocol::TLS13)
        {
            warnings
                .push("TLS 1.3 support inconclusive - grade based on incomplete data".to_string());
        }
        let mut score = score_after_vulns;
        if !unconditional_f.is_empty() {
            score = 0;
        }

        // Determine grade
        let mut grade = Grade::from_score(score).min(grade_cap.unwrap_or(Grade::APlus));

        let cert_grade = certificate_override(certificate, &mut warnings);
        // Every F reason leads the list, followed by every other cap and
        // warning that applies, as SSL Labs lists them all.
        warnings.splice(
            0..0,
            unconditional_f
                .iter()
                .map(|reason| format!("{reason} - grade F")),
        );
        if let Some((cert_grade, cert_score)) = cert_grade {
            grade = cert_grade;
            score = cert_score;
            qualify_grade_warnings(&mut warnings);
        }
        // Note: certificate=None means cert evaluation was skipped (e.g. protocol-only scan).
        // On a full TLS scan a certificate phase that retrieved no certificate is graded
        // Grade::Unverified upstream (see Scanner::calculate_rating) — distinct from the
        // Grade::T set above, which means a certificate WAS retrieved and is not trusted.

        RatingResult {
            grade,
            score,
            certificate_score,
            protocol_score,
            key_exchange_score,
            cipher_strength_score,
            warnings,
        }
    }

    /// SSL Labs caps for missing TLS 1.2 and legacy ciphers (rating guide
    /// 2009i-2009p): no TLS 1.2 (nor 1.3) caps at C, RC4 at B, RC4 or a 64-bit
    /// block cipher (3DES, DES, IDEA, RC2) negotiated with TLS 1.1+ at C,
    /// RC4-only servers, suites weaker than 112 bits and SSL 3.0 as the best
    /// protocol fail, and no forward secrecy or no AEAD suite caps at B.
    fn legacy_cipher_caps(
        protocols: &[ProtocolTestResult],
        ciphers: &HashMap<Protocol, ProtocolCipherSummary>,
    ) -> Vec<(Grade, &'static str)> {
        let modern = |protocol: &Protocol| matches!(protocol, Protocol::TLS11 | Protocol::TLS12);
        let suites = || {
            ciphers.iter().flat_map(|(protocol, summary)| {
                summary.supported_ciphers.iter().map(move |c| (protocol, c))
            })
        };

        // An inconclusive probe (timeout, rate limiting) is not evidence that
        // the protocol is missing, so it must not trigger the cap.
        let maybe_supports = |proto: Protocol| {
            protocols
                .iter()
                .any(|p| (p.supported || p.inconclusive) && p.protocol == proto)
        };

        let mut caps = Vec::new();
        if protocols.iter().any(|p| p.supported)
            && !maybe_supports(Protocol::TLS12)
            && !maybe_supports(Protocol::TLS13)
        {
            caps.push((Grade::C, "TLS 1.2 not supported - grade capped at C"));
        }
        if suites().next().is_some() && suites().all(|(_, cipher)| cipher.is_rc4()) {
            caps.push((Grade::F, "Only RC4 cipher suites supported - grade F"));
        } else if suites().any(|(protocol, cipher)| modern(protocol) && cipher.is_rc4()) {
            caps.push((
                Grade::C,
                "RC4 used with TLS 1.1 or newer - grade capped at C",
            ));
        } else if suites().any(|(_, cipher)| cipher.is_rc4()) {
            caps.push((Grade::B, "RC4 supported - grade capped at B"));
        }
        // Suites weaker than 112 bits (single DES, 40/56-bit RC2 and RC4) fail
        // (2009n "explicit penalty", F as testssl.sh grades it). NULL and
        // EXPORT suites already grade F on their own.
        if suites()
            .any(|(_, cipher)| cipher.bits < 112 && !cipher.export && !cipher.is_null_encryption())
        {
            caps.push((
                Grade::F,
                "Cipher suites weaker than 112 bits supported - grade F",
            ));
        }
        // SSL Labs only caps when a modern client would actually negotiate the
        // 64-bit block cipher: it is the server's preferred suite, or the only
        // kind offered, on TLS 1.1+. Merely accepting 3DES as a last resort
        // (google.com) does not cap the grade.
        let negotiates_64_bit = |summary: &ProtocolCipherSummary| {
            summary
                .preferred_cipher
                .as_ref()
                .is_some_and(|cipher| cipher.uses_64_bit_block())
                || (!summary.supported_ciphers.is_empty()
                    && summary
                        .supported_ciphers
                        .iter()
                        .all(|cipher| cipher.uses_64_bit_block()))
        };
        if ciphers
            .iter()
            .any(|(protocol, summary)| modern(protocol) && negotiates_64_bit(summary))
        {
            caps.push((
                Grade::C,
                "64-bit block cipher (3DES) negotiated with TLS 1.1 or newer - grade capped at C",
            ));
        }
        // SSL 3.0 as the best protocol fails (2009i). An inconclusive TLS
        // probe is not evidence that TLS is missing.
        if protocols
            .iter()
            .any(|p| p.supported && p.protocol == Protocol::SSLv3)
            && ![
                Protocol::TLS10,
                Protocol::TLS11,
                Protocol::TLS12,
                Protocol::TLS13,
            ]
            .into_iter()
            .any(maybe_supports)
        {
            caps.push((Grade::F, "SSL 3.0 is the best protocol supported - grade F"));
        }
        // No forward secrecy or no AEAD suite at all caps at B (2009p). Only a
        // complete cipher list proves a suite kind is missing.
        let complete = ciphers.values().all(|summary| summary.failed_probes == 0);
        if complete && suites().next().is_some() {
            if !suites().any(|(_, cipher)| cipher.has_forward_secrecy()) {
                caps.push((
                    Grade::B,
                    "Forward secrecy not supported - grade capped at B",
                ));
            }
            if !suites().any(|(_, cipher)| cipher.is_aead()) {
                caps.push((
                    Grade::B,
                    "No AEAD cipher suites supported - grade capped at B",
                ));
            }
        }
        caps
    }

    /// Calculate certificate score (0-100)
    fn calculate_certificate_score(certificate: Option<&ValidationResult>) -> u8 {
        let Some(cert) = certificate else {
            return 0;
        };

        let mut score = 100u8;

        // Expired certificate
        if !cert.not_expired {
            return 0;
        }

        // Invalid hostname
        if !cert.hostname_match {
            return 0;
        }

        // A key no browser supports, or a leaf not usable for TLS servers,
        // leaves the certificate untrusted
        if has_unsupported_key(cert) || leaf_not_for_server_auth(cert) {
            return 0;
        }

        // Trust chain invalid
        if !cert.trust_chain_valid {
            return 0;
        }

        // Deduct points for issues
        use crate::certificates::validator::IssueSeverity;
        for issue in &cert.issues {
            let deduction = match issue.severity {
                IssueSeverity::Critical => 40,
                IssueSeverity::High => 20,
                IssueSeverity::Medium => 10,
                IssueSeverity::Low => 5,
                IssueSeverity::Info => 0,
            };
            score = score.saturating_sub(deduction);
        }

        score
    }

    /// Apply vulnerability penalties following SSL Labs' rating guide.
    ///
    /// Vulnerabilities SSL Labs grades get its grade (see
    /// [`ssl_labs_vulnerability_grading`]): an exploitable one is F whatever
    /// the score, CRIME caps at C, weak DH (Logjam) at B. Findings already
    /// graded by a protocol or cipher rule add nothing here, so they are not
    /// counted twice. Vulnerabilities SSL Labs does not test keep a
    /// severity-based deduction.
    fn apply_vulnerability_penalties(
        mut score: u8,
        vulnerabilities: &[VulnerabilityResult],
    ) -> (u8, Vec<String>) {
        let mut warnings = Vec::new();

        for vuln in vulnerabilities {
            // Only confirmed vulnerabilities affect the grade. An inconclusive
            // finding (e.g. a remote timing oracle the scanner could not confirm)
            // is surfaced in the report's vulnerability section but must not tank
            // the grade on unconfirmed evidence: doing so contradicts its
            // "Inconclusive" status and re-introduces the timing-jitter false
            // positives the detectors deliberately downgrade to inconclusive.
            if vuln.status() != crate::vulnerabilities::FindingStatus::ConfirmedVulnerable {
                continue;
            }

            let (cap, deduction, warning) =
                match ssl_labs_vulnerability_grading(vuln.vuln_type, vuln.severity) {
                    VulnerabilityGrading::GradedElsewhere => continue,
                    VulnerabilityGrading::Cap(cap) => (
                        cap,
                        0,
                        format!("Vulnerable to {:?} - grade capped at {cap}", vuln.vuln_type),
                    ),
                    VulnerabilityGrading::Severity => {
                        use crate::vulnerabilities::Severity;
                        let (deduction, label) = match vuln.severity {
                            Severity::Critical => (40, "Critical vulnerability"),
                            Severity::High => (20, "High severity vulnerability"),
                            Severity::Medium => (10, "Medium severity vulnerability"),
                            Severity::Low => (5, "Low severity vulnerability"),
                            Severity::Info => continue,
                        };
                        (
                            Grade::APlus,
                            deduction,
                            format!("{label}: {:?}", vuln.vuln_type),
                        )
                    }
                };

            score = score.saturating_sub(deduction).min(cap.max_score());
            warnings.push(warning);
        }

        (score, warnings)
    }
}

/// How a confirmed vulnerability affects the grade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VulnerabilityGrading {
    /// SSL Labs grade cap (F for exploitable vulnerabilities).
    Cap(Grade),
    /// Already graded by a protocol or cipher rule, or not graded by SSL Labs
    /// at all; adding a penalty would count it twice.
    GradedElsewhere,
    /// Not tested by SSL Labs: a deduction by the finding's severity.
    Severity,
}

impl VulnerabilityGrading {
    /// The grade cap of this rule, if it is one.
    fn cap(self) -> Option<Grade> {
        match self {
            Self::Cap(cap) => Some(cap),
            Self::GradedElsewhere | Self::Severity => None,
        }
    }
}

/// SSL Labs SSL Server Rating Guide rules for vulnerabilities (2009c-2009r).
fn ssl_labs_vulnerability_grading(
    vuln_type: crate::vulnerabilities::VulnerabilityType,
    severity: crate::vulnerabilities::Severity,
) -> VulnerabilityGrading {
    use crate::vulnerabilities::VulnerabilityType as V;
    match vuln_type {
        // Exploitable vulnerabilities and insecure renegotiation: F.
        V::Heartbleed
        | V::CCSInjection
        | V::Ticketbleed
        | V::ROBOT
        | V::DROWN
        | V::POODLEtls
        | V::PaddingOracle2016
        | V::ZombiePoodle
        | V::GoldenDoodle
        | V::SleepingPoodle
        | V::OpenSsl0Length
        | V::Renegotiation => VulnerabilityGrading::Cap(Grade::F),
        // CRIME (TLS compression) caps at C (2009j).
        V::CRIME => VulnerabilityGrading::Cap(Grade::C),
        // Logjam is reported for export DHE and groups below 1024 bits,
        // which the detector marks Critical: F (2009i), and for a 1024-bit
        // common prime (High), which as a group below 2048 bits caps at B
        // (2009j).
        V::LOGJAM if severity == crate::vulnerabilities::Severity::Critical => {
            VulnerabilityGrading::Cap(Grade::F)
        }
        V::LOGJAM => VulnerabilityGrading::Cap(Grade::B),
        // Graded by other rules: POODLE by the SSL 3.0 cap, RC4 and SWEET32 by
        // the cipher caps, NULL and FREAK (export suites) by the cipher F.
        // TLS_FALLBACK_SCSV (2009r) and BEAST no longer affect the grade.
        // Client-initiated renegotiation (CVE-2011-1473) is a warning in SSL
        // Labs and testssl.sh, never a grade change.
        V::POODLE
        | V::RC4
        | V::SWEET32
        | V::NullCipher
        | V::FREAK
        | V::TLSFallback
        | V::BEAST
        | V::ClientInitiatedRenegotiation => VulnerabilityGrading::GradedElsewhere,
        V::BREACH
        | V::LUCKY13
        | V::Winshock
        | V::StarttlsInjection
        | V::Opossum
        | V::EarlyDataReplay
        | V::GREASE => VulnerabilityGrading::Severity,
    }
}

/// SSL Labs protocol caps: no TLS 1.3 caps at A- (2009r), TLS 1.0 or 1.1 at
/// B (2009q), SSL 3.0 at B (2009h) or, when a CBC suite on it leaves the
/// server open to POODLE, at C (2009g), and a protocol without RFC 5746
/// secure renegotiation at A- (2009e warning; SSL Labs gave Go servers
/// without it A-). These are hard caps on the
/// overall score: a strong cipher and key-exchange configuration cannot lift
/// a server offering deprecated protocols above them. An inconclusive TLS 1.3
/// probe (timeout, rate limiting) is not proof that TLS 1.3 is missing, so it
/// does not cap; the grade then carries an incomplete-data warning instead.
fn protocol_caps(
    protocols: &[ProtocolTestResult],
    ciphers: &HashMap<Protocol, ProtocolCipherSummary>,
) -> Vec<(Grade, &'static str)> {
    let supports = |proto: Protocol| protocols.iter().any(|p| p.supported && p.protocol == proto);
    let tls13_unknown = protocols
        .iter()
        .any(|p| p.inconclusive && p.protocol == Protocol::TLS13);
    let mut caps = Vec::new();
    if !supports(Protocol::TLS13) && !tls13_unknown {
        caps.push((Grade::AMinus, "TLS 1.3 not supported - grade capped at A-"));
    }
    if supports(Protocol::SSLv3) {
        // POODLE needs a CBC suite: every SSL 3.0 block cipher runs in CBC
        // mode. Only a complete SSL 3.0 list of RC4/NULL suites rules it out.
        let poodle_free = ciphers.get(&Protocol::SSLv3).is_some_and(|summary| {
            summary.failed_probes == 0
                && !summary.supported_ciphers.is_empty()
                && summary
                    .supported_ciphers
                    .iter()
                    .all(|cipher| cipher.is_rc4() || cipher.is_null_encryption())
        });
        caps.push(if poodle_free {
            (Grade::B, "SSL 3.0 supported - grade capped at B")
        } else {
            (Grade::C, "SSL 3.0 supported - grade capped at C")
        });
    }
    if supports(Protocol::TLS10) || supports(Protocol::TLS11) {
        caps.push((Grade::B, "TLS 1.0 or TLS 1.1 supported - grade capped at B"));
    }
    // "Warning: Secure renegotiation is not supported" (2009e); a warning
    // gives A- to an otherwise good server.
    if protocols
        .iter()
        .any(|p| p.supported && p.secure_renegotiation == Some(false))
    {
        caps.push((
            Grade::AMinus,
            "Secure renegotiation (RFC 5746) not supported - grade capped at A-",
        ));
    }
    caps
}

/// SSL Labs caps for the certificate key (2009e): an RSA/DSA key below 1024
/// bits is insecure (F), one below 2048 bits (or an EC key below 224) is weak
/// (B). The certificate validator reports them as Critical and High
/// `ShortKeyLength` issues. An RSA exponent of 1 is insecure too (2009l, F),
/// and so is an MD2 or MD5 certificate signature (2009e, F), which also
/// leaves the certificate untrusted (T) unless trust is ignored.
/// SSL Labs caps a chain that is trusted only because a missing intermediate
/// was downloaded through AIA at B ("This server's certificate chain is
/// incomplete. Grade capped to B."). An untrusted chain is graded T instead.
fn incomplete_chain_cap(certificate: Option<&ValidationResult>) -> Option<(Grade, &'static str)> {
    use crate::certificates::validator::IssueType;
    certificate
        .filter(|cert| {
            cert.trust_chain_valid
                && cert
                    .issues
                    .iter()
                    .any(|issue| issue.issue_type == IssueType::ChainIncomplete)
        })
        .map(|_| (Grade::B, "Incomplete certificate chain - grade capped at B"))
}

/// Grade a certificate problem overrides the security grade with (score 0).
/// Priority: expired/untrusted (T) takes precedence over mismatch (M),
/// because an expired cert is a more severe trust failure. The score is
/// zeroed to avoid contradictory output such as { grade: T, score: 96 }.
fn certificate_override(
    certificate: Option<&ValidationResult>,
    warnings: &mut Vec<String>,
) -> Option<(Grade, u8)> {
    let cert = certificate?;
    if !cert.not_expired || !cert.trust_chain_valid || !cert.signature_valid {
        // Expired, untrusted chain, or a SHA-1/MD5 signed leaf or
        // intermediate (SSL Labs 2009n no longer trusts it): T.
        Some((Grade::T, 0))
    } else if has_unsupported_key(cert) {
        // DSA, GOST or unknown key: no browser can use it, so SSL Labs
        // reports the certificate as not trusted (T).
        warnings.push(UNSUPPORTED_KEY_WARNING.to_string());
        Some((Grade::T, 0))
    } else if leaf_not_for_server_auth(cert) {
        // A leaf whose extendedKeyUsage excludes serverAuth: every client
        // rejects it for a TLS server, as it rejects such an intermediate.
        warnings.push(NOT_FOR_SERVER_AUTH_WARNING.to_string());
        Some((Grade::T, 0))
    } else if !cert.hostname_match {
        Some((Grade::M, 0))
    } else {
        None
    }
}

const LETTER_GRADES: [&str; 8] = ["A+", "A", "A-", "B", "C", "D", "E", "F"];

/// Under a certificate grade (T, M, or Unverified when no certificate was
/// retrieved) every "grade F" or "grade capped at X" warning describes the
/// grade with certificate issues ignored, like SSL Labs' `gradeTrustIgnored`,
/// so it says so instead of contradicting the grade shown. Idempotent.
pub(crate) fn qualify_grade_warnings(warnings: &mut [String]) {
    for warning in warnings.iter_mut() {
        let grades = warning
            .rsplit_once(" - grade ")
            .map(|(_, tail)| tail.strip_prefix("capped at ").unwrap_or(tail));
        if grades.is_some_and(|grade| LETTER_GRADES.contains(&grade)) {
            warning.push_str(" if certificate issues are ignored");
        }
    }
}

const UNSUPPORTED_KEY_WARNING: &str =
    "Certificate key algorithm not supported by browsers - certificate not trusted (grade T)";

const NOT_FOR_SERVER_AUTH_WARNING: &str = "Certificate extendedKeyUsage does not permit TLS server authentication - certificate not trusted (grade T)";

/// The leaf's extendedKeyUsage omits serverAuth (the validator's
/// `MissingExtension` issue): RFC 5280 §4.2.1.12 restricts the certificate
/// to the listed purposes, so no client accepts it from a TLS server.
fn leaf_not_for_server_auth(cert: &ValidationResult) -> bool {
    use crate::certificates::validator::IssueType;
    cert.issues
        .iter()
        .any(|issue| issue.issue_type == IssueType::MissingExtension)
}

/// A leaf or intermediate key of a type browsers do not support (DSA, GOST,
/// an unrecognised OID): the certificate is untrusted, like SSL Labs' T.
fn has_unsupported_key(cert: &ValidationResult) -> bool {
    use crate::certificates::validator::IssueType;
    cert.issues
        .iter()
        .any(|issue| issue.issue_type == IssueType::UnsupportedKeyAlgorithm)
}

fn certificate_key_cap(certificate: Option<&ValidationResult>) -> Option<(Grade, &'static str)> {
    use crate::certificates::validator::{IssueSeverity, IssueType};
    certificate
        .into_iter()
        .flat_map(|cert| cert.issues.iter())
        .filter_map(|issue| match (issue.issue_type, issue.severity) {
            (IssueType::InsecureRsaExponent, _) => Some((
                Grade::F,
                "Insecure certificate key (RSA exponent 1) - grade F",
            )),
            // MD2/MD4/MD5 signatures (Critical; SHA-1 is High and grades T).
            (IssueType::WeakSignature, IssueSeverity::Critical) => Some((
                Grade::F,
                "Insecure certificate signature (MD2/MD4/MD5) - grade F",
            )),
            (IssueType::ShortKeyLength, IssueSeverity::Critical) => {
                Some((Grade::F, "Insecure certificate key - grade F"))
            }
            (IssueType::ShortKeyLength, IssueSeverity::High) => {
                Some((Grade::B, "Weak certificate key - grade capped at B"))
            }
            _ => None,
        })
        .min_by_key(|(grade, _)| *grade)
}

/// One warning per protocol with failed cipher probes (connection errors,
/// server rate limiting): its suite list is unknown or incomplete, so the
/// grade rests on incomplete data. The warning withholds A+ but does not lower
/// the letter grade the observed suites support.
fn unenumerated_cipher_warnings(ciphers: &HashMap<Protocol, ProtocolCipherSummary>) -> Vec<String> {
    let mut failed: Vec<(Protocol, usize, bool)> = ciphers
        .iter()
        .filter(|(_, summary)| summary.failed_probes > 0)
        .map(|(protocol, summary)| (*protocol, summary.failed_probes, summary.not_enumerated()))
        .collect();
    failed.sort();
    failed
        .into_iter()
        .map(|(protocol, failed_probes, not_enumerated)| {
            let what = if not_enumerated {
                "cipher suites not enumerated"
            } else {
                "cipher list incomplete"
            };
            format!(
                "{protocol} {what} ({failed_probes} probes failed) - grade based on incomplete data"
            )
        })
        .collect()
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "scoring_tests.rs"]
mod tests;
