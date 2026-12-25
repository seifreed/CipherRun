use super::{AnycastDetection, AnycastScanResults, IpScanResult};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

impl super::AnycastScanner {
    /// Detect Anycast deployment by comparing scan results
    pub(super) fn detect_anycast(results: &[IpScanResult]) -> AnycastDetection {
        let successful_results: Vec<_> = results.iter().filter(|r| r.error.is_none()).collect();

        if successful_results.len() < 2 {
            return AnycastDetection {
                is_anycast: false,
                confidence: 0.0,
                reasons: vec!["Insufficient successful scans to determine Anycast".to_string()],
                certificate_fingerprints: HashSet::new(),
                cipher_preferences: HashMap::new(),
                protocol_support: HashMap::new(),
            };
        }

        let mut is_anycast = false;
        let mut reasons = Vec::new();
        let mut certificate_fingerprints = HashSet::new();
        let mut cipher_preferences: HashMap<IpAddr, String> = HashMap::new();
        let mut protocol_support: HashMap<IpAddr, Vec<String>> = HashMap::new();

        // Compare certificate fingerprints
        for result in &successful_results {
            if let Some(cert) = &result.results.certificate_chain
                && let Some(fingerprint) =
                    &cert.chain.leaf().and_then(|c| c.fingerprint_sha256.clone())
            {
                certificate_fingerprints.insert(fingerprint.clone());
            }

            // Extract a deterministic per-protocol preferred-cipher signature.
            // `ciphers` is a HashMap whose iteration order is randomized per
            // instance, so picking `.values().next()` would compare an arbitrary
            // (and differing) protocol's cipher across IPs and flag identical
            // backends as anycast nondeterministically. Build a sorted signature
            // of every protocol's preferred cipher so two IPs differ only when
            // their actual preferences differ.
            let mut cipher_signature: Vec<String> = result
                .results
                .ciphers
                .iter()
                .filter_map(|(protocol, summary)| {
                    summary
                        .preferred_cipher
                        .as_ref()
                        .map(|cipher| format!("{}={}", protocol, cipher.openssl_name))
                })
                .collect();
            cipher_signature.sort();
            if !cipher_signature.is_empty() {
                cipher_preferences.insert(result.ip, cipher_signature.join(","));
            }

            // Extract protocol support
            let protocols: Vec<String> = result
                .results
                .protocols
                .iter()
                .filter(|p| p.supported)
                .map(|p| p.protocol.to_string())
                .collect();
            protocol_support.insert(result.ip, protocols);
        }

        // Check for different certificates (strong Anycast indicator)
        if certificate_fingerprints.len() > 1 {
            is_anycast = true;
            reasons.push(format!(
                "Different certificates detected ({} unique fingerprints)",
                certificate_fingerprints.len()
            ));
        }

        // Check for different cipher preferences
        let unique_ciphers: HashSet<_> = cipher_preferences.values().cloned().collect();
        if unique_ciphers.len() > 1 {
            is_anycast = true;
            reasons.push(format!(
                "Different cipher preferences detected ({} unique)",
                unique_ciphers.len()
            ));
        }

        // Check for different protocol support
        let protocol_sets: Vec<HashSet<String>> = protocol_support
            .values()
            .map(|v| v.iter().cloned().collect())
            .collect();

        if protocol_sets.len() >= 2
            && protocol_sets
                .first()
                .is_some_and(|first_set| protocol_sets.iter().any(|set| set != first_set))
        {
            is_anycast = true;
            reasons.push("Different protocol support detected".to_string());
        }

        // Calculate confidence score
        let confidence = if is_anycast {
            let mut score: f32 = 0.0;

            // Certificate differences = high confidence
            if certificate_fingerprints.len() > 1 {
                score += 0.7;
            }

            // Cipher differences = medium confidence
            if unique_ciphers.len() > 1 {
                score += 0.2;
            }

            // Protocol differences = low confidence
            if protocol_sets.len() >= 2
                && protocol_sets
                    .first()
                    .is_some_and(|first_set| protocol_sets.iter().any(|s| s != first_set))
            {
                score += 0.1;
            }

            score.min(1.0)
        } else if certificate_fingerprints.len() == 1
            && unique_ciphers.len() == 1
            && protocol_sets
                .first()
                .is_some_and(|first_set| protocol_sets.iter().all(|s| s == first_set))
        {
            0.0 // Not Anycast
        } else {
            0.5 // Uncertain
        };

        if !is_anycast && certificate_fingerprints.len() == 1 {
            reasons.push("All IPs return identical certificates".to_string());
            reasons.push("All IPs have matching cipher preferences".to_string());
            reasons.push("All IPs have identical protocol support".to_string());
        }

        AnycastDetection {
            is_anycast,
            confidence: confidence as f64,
            reasons,
            certificate_fingerprints,
            cipher_preferences,
            protocol_support,
        }
    }
}

impl AnycastScanResults {
    /// Display results summary
    pub fn display_summary(&self) {
        self.write_summary(&mut std::io::stdout().lock())
            .expect("failed to write Anycast scan summary");
    }

    pub(super) fn write_summary(&self, output: &mut impl std::io::Write) -> std::io::Result<()> {
        use colored::Colorize;
        writeln!(output, "\n{}", "=".repeat(60).cyan())?;
        writeln!(output, "{}", "Anycast Scan Results".cyan().bold())?;
        writeln!(output, "{}", "=".repeat(60).cyan())?;

        writeln!(output, "Hostname:         {}", self.hostname.green())?;
        writeln!(output, "Port:             {}", self.port)?;
        writeln!(output, "Total IPs:        {}", self.total_ips)?;
        let (successful, total) = (self.successful_scans, self.total_ips);
        writeln!(output, "Successful Scans: {successful}/{total}")?;

        writeln!(output, "\n{}", "Per-IP Results:".cyan().bold())?;
        for result in &self.ip_results {
            if let Some(error) = &result.error {
                writeln!(output, "  {} {} - {}", "✗".red(), result.ip, error.red())?;
            } else {
                let cert_status = if let Some(cert) = &result.results.certificate_chain {
                    if cert.validation.valid {
                        "Valid Cert".green()
                    } else {
                        "Invalid Cert".red()
                    }
                } else {
                    "No Cert".yellow()
                };

                let protocol_count = result
                    .results
                    .protocols
                    .iter()
                    .filter(|p| p.supported)
                    .count();

                let ip_summary = format!(
                    "{} {} - {} - {} protocols",
                    "✓".green(),
                    result.ip,
                    cert_status,
                    protocol_count
                );
                writeln!(output, "  {ip_summary}")?;
                for phase in result.results.failed_phases() {
                    writeln!(output, "    {} {}", "!".yellow(), phase.warning().yellow())?;
                }
            }
        }

        writeln!(output, "\n{}", "Anycast Detection:".cyan().bold())?;
        let detection_status = if self.anycast_detection.is_anycast {
            format!(
                "YES (confidence: {:.0}%)",
                self.anycast_detection.confidence * 100.0
            )
            .red()
            .bold()
        } else {
            "NO".green().bold()
        };
        writeln!(output, "  Anycast Detected: {}", detection_status)?;

        if !self.anycast_detection.reasons.is_empty() {
            writeln!(output, "\n  Reasons:")?;
            for reason in &self.anycast_detection.reasons {
                writeln!(output, "    - {}", reason)?;
            }
        }

        if self.anycast_detection.certificate_fingerprints.len() > 1 {
            let unique_certificates = self.anycast_detection.certificate_fingerprints.len();
            writeln!(output, "\n  Unique Certificates: {unique_certificates}")?;
        }

        writeln!(output, "{}", "=".repeat(60).cyan())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{AnycastDetection, AnycastScanResults};
    use std::collections::{HashMap, HashSet};

    #[test]
    fn summary_for_a_single_unicast_endpoint_omits_reasons_and_certificate_count() {
        let results = AnycastScanResults {
            hostname: "example.com".to_string(),
            port: 443,
            total_ips: 0,
            successful_scans: 0,
            ip_results: Vec::new(),
            anycast_detection: AnycastDetection {
                is_anycast: false,
                confidence: 0.0,
                reasons: Vec::new(),
                certificate_fingerprints: HashSet::from(["fp1".to_string()]),
                cipher_preferences: HashMap::new(),
                protocol_support: HashMap::new(),
            },
        };
        let mut output = Vec::new();

        results
            .write_summary(&mut output)
            .expect("writing to memory succeeds");

        let output = String::from_utf8(output).expect("summary is UTF-8");
        assert!(output.contains("Anycast Detected: NO"), "{output}");
        assert!(!output.contains("Reasons:"), "{output}");
        assert!(!output.contains("Unique Certificates"), "{output}");
    }
}
