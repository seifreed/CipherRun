use super::{
    Ja3Fingerprint, Ja3Signature, Ja3sFingerprint, Ja3sSignature, JarmFingerprint,
    ScannerFormatter, format_threat_level,
};
use colored::Colorize;
impl<'a> ScannerFormatter<'a> {
    /// Display JA3 fingerprint results
    pub fn display_ja3_results(&self, ja3: &Ja3Fingerprint, signature: Option<&Ja3Signature>) {
        self.print_section("JA3 Fingerprint:", 50);

        println!("  JA3 Hash:       {}", ja3.ja3_hash.green().bold());
        println!(
            "  SSL Version:    {} ({})",
            ja3.ssl_version_name().cyan(),
            ja3.ssl_version
        );
        println!("  Cipher Suites:  {} suites", ja3.ciphers.len());
        println!("  Extensions:     {} extensions", ja3.extensions.len());
        println!("  Curves:         {} curves", ja3.curves.len());
        println!("  Point Formats:  {} formats", ja3.point_formats.len());

        if !ja3.curves.is_empty() {
            let curve_names = ja3.curve_names();
            println!("  Named Curves:   {}", curve_names.join(", ").cyan());
        }

        println!("\n  JA3 String:");
        println!("  {}", ja3.ja3_string.dimmed());

        self.display_ja3_signature_match(signature);
    }

    /// Display JA3 signature match
    fn display_ja3_signature_match(&self, signature: Option<&Ja3Signature>) {
        println!("\n{}", self.section_header("Database Match:"));
        println!("{}", "-".repeat(self.expand_width(50)));

        if let Some(sig) = signature {
            let threat_color = format_threat_level(&sig.threat_level);

            println!("  Name:         {}", sig.name.green().bold());
            println!("  Category:     {}", sig.category.cyan());
            println!("  Description:  {}", sig.description);
            println!("  Threat Level: {}", threat_color);

            if sig.threat_level != "none" {
                println!(
                    "\n  {} This fingerprint may indicate suspicious activity!",
                    "!".yellow().bold()
                );
            }
        } else {
            println!("  {} No match found in signature database", "i".cyan());
            println!("  This is a unique or unknown TLS client fingerprint");
        }
    }

    /// Display JA3S fingerprint results
    pub fn display_ja3s_results(&self, ja3s: &Ja3sFingerprint, signature: Option<&Ja3sSignature>) {
        self.print_section("JA3S Fingerprint:", 50);

        println!("  JA3S Hash:      {}", ja3s.ja3s_hash.green().bold());
        println!(
            "  SSL Version:    {} ({})",
            ja3s.version_name().cyan(),
            ja3s.ssl_version
        );
        println!(
            "  Cipher:         {} (0x{:04X})",
            ja3s.cipher_name().cyan(),
            ja3s.cipher
        );
        println!("  Extensions:     {} extensions", ja3s.extensions.len());

        if !ja3s.extensions.is_empty() {
            let ext_names = ja3s.extension_names();
            println!("  Extension List: {}", ext_names.join(", ").cyan());
        }

        println!("\n  JA3S String:");
        println!("  {}", ja3s.ja3s_string.dimmed());

        self.display_ja3s_signature_match(signature);
    }

    /// Display JA3S signature match
    fn display_ja3s_signature_match(&self, signature: Option<&Ja3sSignature>) {
        println!("\n{}", self.section_header("Database Match:"));
        println!("{}", "-".repeat(self.expand_width(50)));

        if let Some(sig) = signature {
            println!("  Name:         {}", sig.name.green().bold());
            println!(
                "  Type:         {}",
                format!("{}", sig.server_type).yellow()
            );
            println!("  Description:  {}", sig.description);

            if !sig.common_ports.is_empty() {
                let ports_str: Vec<String> =
                    sig.common_ports.iter().map(|p| p.to_string()).collect();
                println!("  Common Ports: {}", ports_str.join(", ").cyan());
            }

            if !sig.indicators.is_empty() {
                println!("\n  Indicators:");
                for indicator in &sig.indicators {
                    println!("    - {}", indicator.dimmed());
                }
            }
        } else {
            println!("  {} No match found in signature database", "i".cyan());
            println!("  This is a unique or unknown TLS server fingerprint");
        }
    }

    /// Display CDN and load-balancer detection results
    pub fn display_cdn_results(
        &self,
        cdn: Option<&crate::fingerprint::CdnDetection>,
        load_balancer: Option<&crate::fingerprint::LoadBalancerInfo>,
    ) {
        if cdn.is_none() && load_balancer.is_none() {
            return;
        }
        self.print_section("CDN / Load Balancer:", 50);

        if let Some(cdn) = cdn {
            let status = if cdn.is_cdn {
                "Yes".green().bold()
            } else {
                "No".normal()
            };
            println!("  CDN Detected:   {}", status);
            if let Some(ref provider) = cdn.cdn_provider {
                println!("  Provider:       {}", provider.cyan());
            }
            if cdn.is_cdn {
                println!("  Confidence:     {:.0}%", cdn.confidence * 100.0);
            }
            if !cdn.indicators.is_empty() {
                println!("  Indicators:");
                for indicator in &cdn.indicators {
                    println!("    - {}", indicator.dimmed());
                }
            }
        }

        if let Some(lb) = load_balancer {
            if lb.detected {
                println!("  Load Balancer:  {}", "Detected".yellow().bold());
                if let Some(ref lb_type) = lb.lb_type {
                    println!("  LB Type:        {}", lb_type.cyan());
                }
                println!(
                    "  Sticky Sessions: {}",
                    if lb.sticky_sessions { "Yes" } else { "No" }
                );
                if !lb.indicators.is_empty() {
                    println!("  LB Indicators:");
                    for indicator in &lb.indicators {
                        println!("    - {}", indicator.dimmed());
                    }
                }
            } else {
                println!("  Load Balancer:  {}", "No".normal());
                if lb.sticky_sessions {
                    println!(
                        "  Sticky Sessions: {}",
                        if lb.sticky_sessions { "Yes" } else { "No" }
                    );
                }
                if !lb.indicators.is_empty() {
                    println!("  LB Indicators:");
                    for indicator in &lb.indicators {
                        println!("    - {}", indicator.dimmed());
                    }
                }
            }
        }
    }

    /// Display JARM fingerprint results
    pub fn display_jarm_results(&self, jarm: &JarmFingerprint) {
        self.print_section("JARM Fingerprint:", 80);

        println!("  JARM Hash:      {}", jarm.hash.green().bold());

        self.display_jarm_signature_match(jarm);

        let total = jarm.raw_responses.len();
        println!(
            "\n  Probes Answered:   {}/{total} (ServerHello)",
            jarm_server_hellos(jarm)
        );
        println!("  Probes Failed:     {}/{total}", jarm.failed_probes);

        if let Some((marker, note)) = jarm_probe_note(jarm) {
            println!("  {} {note}", marker.yellow());
        }
    }

    /// Display JARM signature match
    fn display_jarm_signature_match(&self, jarm: &JarmFingerprint) {
        if let Some(ref sig) = jarm.signature {
            println!("\n{}", self.section_header("Database Match:"));
            println!("{}", "-".repeat(self.expand_width(80)));
            println!("  Name:           {}", sig.name.green().bold());
            println!("  Server Type:    {}", sig.server_type.yellow());

            if let Some(ref desc) = sig.description {
                println!("  Description:    {}", desc.cyan());
            }

            if let Some(ref threat_level) = sig.threat_level {
                let threat_display = format_threat_level(threat_level);
                println!("  Threat Level:   {}", threat_display);

                if threat_level.to_lowercase() == "critical"
                    || threat_level.to_lowercase() == "high"
                {
                    println!(
                        "\n  {} This fingerprint is associated with known malicious infrastructure!",
                        "WARNING:".red().bold()
                    );
                }
            }
        } else {
            println!("\n{}", self.section_header("Database Match:"));
            println!("{}", "-".repeat(self.expand_width(80)));
            println!("  {} No match found in signature database", "i".cyan());
            println!("  This is a unique or unknown JARM fingerprint");
        }
    }
}

/// JARM probes the server answered with a ServerHello.
fn jarm_server_hellos(jarm: &JarmFingerprint) -> usize {
    jarm.raw_responses.iter().filter(|r| *r != "|||").count()
}

/// The note under the JARM probe counts. A probe the server refused (alert or
/// closed connection) is a complete answer, as in jarm.py; only probes that
/// failed in transport make the fingerprint partial.
pub(super) fn jarm_probe_note(jarm: &JarmFingerprint) -> Option<(&'static str, &'static str)> {
    let total = jarm.raw_responses.len();
    if jarm.failed_probes > 0 && jarm.failed_probes >= total {
        Some((
            "!",
            "All JARM probes failed (server may be offline or blocking)",
        ))
    } else if jarm.failed_probes > 0 {
        Some(("!", "Some JARM probes failed (partial fingerprint)"))
    } else if jarm_server_hellos(jarm) == 0 {
        Some((
            "i",
            "The server refused every JARM probe (all-zero fingerprint)",
        ))
    } else {
        None
    }
}
