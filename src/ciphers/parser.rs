// Cipher Parser - Formats and displays cipher information

use super::{
    CipherStrength, CipherSuite,
    tester::{CipherOrder, ProtocolCipherSummary},
};
use crate::protocols::Protocol;
use colored::Colorize;
use std::fmt;

/// Format cipher suite for display
pub struct CipherFormatter;

impl CipherFormatter {
    /// Format cipher name with color based on strength
    pub fn format_cipher(cipher: &CipherSuite, colorize: bool) -> String {
        let name = &cipher.openssl_name;

        if !colorize {
            return name.to_string();
        }

        match cipher.strength() {
            CipherStrength::NULL => name.red().bold().to_string(),
            CipherStrength::Export => name.red().to_string(),
            CipherStrength::Low => name.yellow().to_string(),
            CipherStrength::Medium => name.normal().to_string(),
            CipherStrength::High => name.green().to_string(),
        }
    }

    /// Format cipher with details
    pub fn format_cipher_detailed(cipher: &CipherSuite, colorize: bool) -> String {
        let name = Self::format_cipher(cipher, colorize);
        let mut details = Vec::new();

        // Key exchange
        if !cipher.key_exchange.is_empty() {
            details.push(format!("Kx={}", cipher.key_exchange));
        }

        // Authentication
        if !cipher.authentication.is_empty() {
            details.push(format!("Au={}", cipher.authentication));
        }

        // Encryption
        if !cipher.encryption.is_empty() {
            details.push(format!("Enc={}", cipher.encryption));
        }

        // MAC
        if !cipher.mac.is_empty() && cipher.mac != "AEAD" {
            details.push(format!("Mac={}", cipher.mac));
        }

        // Bits
        details.push(format!("{}bits", cipher.bits));

        // Forward Secrecy
        if cipher.has_forward_secrecy() {
            let fs = if colorize {
                "FS".green().to_string()
            } else {
                "FS".to_string()
            };
            details.push(fs);
        }

        // AEAD
        if cipher.is_aead() {
            let aead = if colorize {
                "AEAD".green().to_string()
            } else {
                "AEAD".to_string()
            };
            details.push(aead);
        }

        format!("{} ({})", name, details.join(", "))
    }

    /// Format cipher hexcode
    pub fn format_hexcode(cipher: &CipherSuite) -> String {
        format!("0x{}", cipher.hexcode.to_uppercase())
    }

    /// Format strength indicator
    pub fn format_strength(strength: CipherStrength, colorize: bool) -> String {
        let text = strength.to_string();

        if !colorize {
            return text;
        }

        match strength {
            CipherStrength::NULL => text.red().bold().to_string(),
            CipherStrength::Export => text.red().to_string(),
            CipherStrength::Low => text.yellow().to_string(),
            CipherStrength::Medium => text.normal().to_string(),
            CipherStrength::High => text.green().to_string(),
        }
    }
}

/// Cipher-order verdict shown when the server's choices were inconsistent or
/// the order probes failed.
const UNDETERMINED_CIPHER_ORDER: &str =
    "UNDETERMINED (inconsistent server choices or failed probes)";

/// Display summary of cipher testing results
impl fmt::Display for ProtocolCipherSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Protocol: {}", self.protocol)?;
        writeln!(f, "Supported Ciphers: {}", self.counts.total)?;
        writeln!(f)?;

        // Cipher counts by strength
        if self.counts.null_ciphers > 0 {
            writeln!(f, "  NULL ciphers:   {}", self.counts.null_ciphers)?;
        }
        if self.counts.export_ciphers > 0 {
            writeln!(f, "  EXPORT ciphers: {}", self.counts.export_ciphers)?;
        }
        if self.counts.low_strength > 0 {
            writeln!(f, "  LOW strength:   {}", self.counts.low_strength)?;
        }
        if self.counts.medium_strength > 0 {
            writeln!(f, "  MEDIUM strength: {}", self.counts.medium_strength)?;
        }
        if self.counts.high_strength > 0 {
            writeln!(f, "  HIGH strength:  {}", self.counts.high_strength)?;
        }

        writeln!(f)?;

        // Features
        writeln!(
            f,
            "  Forward Secrecy: {}/{}",
            self.counts.forward_secrecy, self.counts.total
        )?;
        writeln!(
            f,
            "  AEAD:            {}/{}",
            self.counts.aead, self.counts.total
        )?;

        writeln!(f)?;

        // Server preference
        if self.server_ordered {
            writeln!(f, "  Server Cipher Order: YES")?;
            if let Some(cipher) = &self.preferred_cipher {
                writeln!(f, "  Preferred Cipher: {}", cipher.openssl_name)?;
            }
        } else if self.cipher_order == CipherOrder::Client {
            writeln!(f, "  Server Cipher Order: NO (client preference)")?;
        } else {
            writeln!(f, "  Server Cipher Order: {UNDETERMINED_CIPHER_ORDER}")?;
        }

        Ok(())
    }
}

/// Create cipher list output in testssl.sh style
pub struct CipherListFormatter;

impl CipherListFormatter {
    /// Format cipher list for terminal output
    pub fn format_list(ciphers: &[CipherSuite], protocol: Protocol, colorize: bool) -> String {
        let mut output = String::new();

        if colorize {
            output.push_str(&format!("\n{}\n", protocol.to_string().cyan().bold()));
        } else {
            output.push_str(&format!("\n{}\n", protocol));
        }

        output.push_str(&"-".repeat(80));
        output.push('\n');

        for cipher in ciphers {
            let hex = CipherFormatter::format_hexcode(cipher);
            let name = CipherFormatter::format_cipher(cipher, colorize);
            let strength = CipherFormatter::format_strength(cipher.strength(), colorize);

            // Format: hexcode  name  [strength]  details
            output.push_str(&format!("{:<12} {:<45} [{:<8}]", hex, name, strength));

            // Add markers
            let mut markers = Vec::new();
            if cipher.has_forward_secrecy() {
                markers.push("FS");
            }
            if cipher.is_aead() {
                markers.push("AEAD");
            }
            if cipher.export {
                markers.push("EXPORT");
            }

            if !markers.is_empty() {
                output.push_str(&format!(" {}", markers.join(", ")));
            }

            output.push('\n');
        }

        output
    }

    /// Format cipher list as CSV
    pub fn format_csv(ciphers: &[CipherSuite], protocol: Protocol) -> String {
        let mut output = String::new();

        // Header
        output.push_str(
            "Protocol,Hexcode,OpenSSL Name,IANA Name,Kx,Au,Enc,Mac,Bits,FS,AEAD,Export,Strength\n",
        );

        // Data rows
        for cipher in ciphers {
            output.push_str(&format!(
                "{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
                protocol,
                cipher.hexcode,
                cipher.openssl_name,
                cipher.iana_name,
                cipher.key_exchange,
                cipher.authentication,
                cipher.encryption,
                cipher.mac,
                cipher.bits,
                cipher.has_forward_secrecy(),
                cipher.is_aead(),
                cipher.export,
                cipher.strength()
            ));
        }

        output
    }
}

/// Create cipher comparison table
pub struct CipherComparisonFormatter;

impl CipherComparisonFormatter {
    /// Compare ciphers across protocols
    pub fn format_comparison(
        summaries: &std::collections::HashMap<Protocol, ProtocolCipherSummary>,
        colorize: bool,
    ) -> String {
        let mut output = String::new();

        if colorize {
            output.push_str(&format!(
                "\n{}\n",
                "Cipher Support Across Protocols".cyan().bold()
            ));
        } else {
            output.push_str("\nCipher Support Across Protocols\n");
        }

        output.push_str(&"=".repeat(80));
        output.push('\n');

        // Header
        output.push_str(&format!(
            "{:<10} {:>8} {:>8} {:>8} {:>8} {:>8}\n",
            "Protocol", "Total", "NULL", "EXPORT", "FS", "AEAD"
        ));
        output.push_str(&"-".repeat(80));
        output.push('\n');

        // Sort protocols
        let mut protocols: Vec<_> = summaries.iter().collect();
        protocols.sort_by_key(|(protocol, _)| match protocol {
            Protocol::SSLv2 => 0,
            Protocol::SSLv3 => 1,
            Protocol::TLS10 => 2,
            Protocol::TLS11 => 3,
            Protocol::TLS12 => 4,
            Protocol::TLS13 => 5,
            Protocol::QUIC => 6,
        });

        for (protocol, summary) in protocols {
            let proto_str = if colorize {
                protocol.to_string().cyan().to_string()
            } else {
                protocol.to_string()
            };

            output.push_str(&format!(
                "{:<10} {:>8} {:>8} {:>8} {:>8} {:>8}\n",
                proto_str,
                summary.counts.total,
                summary.counts.null_ciphers,
                summary.counts.export_ciphers,
                summary.counts.forward_secrecy,
                summary.counts.aead
            ));
        }

        output
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    struct FailsWhenWritten(&'static str);

    impl fmt::Write for FailsWhenWritten {
        fn write_str(&mut self, value: &str) -> fmt::Result {
            if value.contains(self.0) {
                Err(fmt::Error)
            } else {
                Ok(())
            }
        }
    }

    fn tls12_aes256_gcm_cipher() -> CipherSuite {
        CipherSuite {
            hexcode: "c030".to_string(),
            openssl_name: "ECDHE-RSA-AES256-GCM-SHA384".to_string(),
            iana_name: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".to_string(),
            protocol: "TLSv1.2".to_string(),
            key_exchange: "ECDHE".to_string(),
            authentication: "RSA".to_string(),
            encryption: "AES256-GCM".to_string(),
            mac: "SHA384".to_string(),
            bits: 256,
            export: false,
        }
    }

    fn tls12_aes128_gcm_cipher() -> CipherSuite {
        CipherSuite {
            hexcode: "c02f".to_string(),
            openssl_name: "ECDHE-RSA-AES128-GCM-SHA256".to_string(),
            iana_name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string(),
            protocol: "TLSv1.2".to_string(),
            key_exchange: "ECDHE".to_string(),
            authentication: "RSA".to_string(),
            encryption: "AES128-GCM".to_string(),
            mac: "AEAD".to_string(),
            bits: 128,
            export: false,
        }
    }

    fn tls13_aead_cipher(hexcode: &str, name: &str, bits: u16) -> CipherSuite {
        CipherSuite {
            hexcode: hexcode.to_string(),
            openssl_name: name.to_string(),
            iana_name: name.to_string(),
            protocol: "TLSv1.3".to_string(),
            key_exchange: "ECDHE".to_string(),
            authentication: "RSA".to_string(),
            encryption: "AESGCM".to_string(),
            mac: "AEAD".to_string(),
            bits,
            export: false,
        }
    }

    #[test]
    fn test_cipher_formatting() {
        let cipher = tls12_aes256_gcm_cipher();

        let formatted = CipherFormatter::format_cipher(&cipher, false);
        assert_eq!(formatted, "ECDHE-RSA-AES256-GCM-SHA384");

        let hex = CipherFormatter::format_hexcode(&cipher);
        assert_eq!(hex, "0xC030");

        let detailed = CipherFormatter::format_cipher_detailed(&cipher, false);
        assert!(detailed.contains("ECDHE"));
        assert!(detailed.contains("256bits"));
        assert!(detailed.contains("FS"));
        assert!(detailed.contains("AEAD"));
    }

    #[test]
    fn test_strength_formatting() {
        let high = CipherFormatter::format_strength(CipherStrength::High, false);
        assert_eq!(high, "HIGH");

        let null = CipherFormatter::format_strength(CipherStrength::NULL, false);
        assert_eq!(null, "NULL");
    }

    #[test]
    fn test_csv_format() {
        let cipher = tls12_aes256_gcm_cipher();

        let csv = CipherListFormatter::format_csv(&[cipher], Protocol::TLS12);
        assert!(csv.contains("Protocol,Hexcode"));
        assert!(csv.contains("TLS 1.2,c030"));
        assert!(csv.contains("ECDHE-RSA-AES256-GCM-SHA384"));
    }

    #[test]
    fn test_format_list_markers() {
        let cipher = tls12_aes128_gcm_cipher();

        let output = CipherListFormatter::format_list(&[cipher], Protocol::TLS12, false);
        assert!(output.contains("FS"));
        assert!(output.contains("AEAD"));

        let colored =
            CipherListFormatter::format_list(&[tls12_aes128_gcm_cipher()], Protocol::TLS12, true);
        assert!(colored.contains("TLS 1.2"));
        assert!(colored.contains("FS"));
        assert!(colored.contains("AEAD"));
    }

    #[test]
    fn format_list_omits_marker_section_when_cipher_has_no_markers() {
        let mut cipher = tls12_aes128_gcm_cipher();
        cipher.openssl_name = "AES128-CBC-SHA256".to_string();
        cipher.iana_name = "TLS_RSA_WITH_AES_128_CBC_SHA256".to_string();
        cipher.key_exchange = "RSA".to_string();
        cipher.encryption = "AES128-CBC".to_string();
        cipher.mac = "SHA256".to_string();

        let output = CipherListFormatter::format_list(&[cipher], Protocol::TLS12, false);

        assert!(output.contains("AES128-CBC-SHA256"));
        assert!(!output.contains(" FS"));
        assert!(!output.contains(" AEAD"));
        assert!(!output.contains(" EXPORT"));
    }

    #[test]
    fn test_protocol_cipher_summary_display_server_preference() {
        let cipher = tls12_aes128_gcm_cipher();

        let mut summary = ProtocolCipherSummary {
            protocol: Protocol::TLS12,
            supported_ciphers: vec![cipher.clone()],
            server_ordered: true,
            cipher_order: crate::ciphers::tester::CipherOrder::Server,
            server_preference: vec!["c02f".to_string()],
            preferred_cipher: Some(cipher),
            counts: Default::default(),
            avg_handshake_time_ms: None,
            failed_probes: 0,
        };
        summary.counts.total = 1;

        let output = summary.to_string();
        assert!(output.contains("Server Cipher Order: YES"));
    }

    #[test]
    fn protocol_cipher_summary_propagates_feature_write_failures() {
        let summary = ProtocolCipherSummary {
            protocol: Protocol::TLS12,
            supported_ciphers: Vec::new(),
            server_ordered: false,
            cipher_order: crate::ciphers::tester::CipherOrder::Client,
            server_preference: Vec::new(),
            preferred_cipher: None,
            counts: Default::default(),
            avg_handshake_time_ms: None,
            failed_probes: 0,
        };

        for field in ["Forward Secrecy", "AEAD:"] {
            assert!(fmt::write(&mut FailsWhenWritten(field), format_args!("{summary}")).is_err());
        }
    }

    #[test]
    fn test_format_cipher_detailed_includes_bits_and_flags() {
        let cipher = tls13_aead_cipher("1301", "TLS_AES_128_GCM_SHA256", 128);

        let formatted = CipherFormatter::format_cipher_detailed(&cipher, false);
        assert!(formatted.contains("Kx=ECDHE"));
        assert!(formatted.contains("128bits"));
        assert!(formatted.contains("FS"));
        assert!(formatted.contains("AEAD"));

        let colored = CipherFormatter::format_cipher_detailed(&cipher, true);
        assert!(colored.contains("128bits"));
        assert!(colored.contains("FS"));
        assert!(colored.contains("AEAD"));
    }

    #[test]
    fn test_format_cipher_detailed_omits_mac_for_aead() {
        let cipher = tls13_aead_cipher("1302", "TLS_AES_256_GCM_SHA384", 256);

        let formatted = CipherFormatter::format_cipher_detailed(&cipher, false);
        assert!(!formatted.contains("Mac="));
    }

    #[test]
    fn colorized_formatters_cover_every_cipher_strength() {
        let cipher = tls12_aes256_gcm_cipher();
        for strength in [
            CipherStrength::NULL,
            CipherStrength::Export,
            CipherStrength::Low,
            CipherStrength::Medium,
            CipherStrength::High,
        ] {
            assert!(!CipherFormatter::format_strength(strength, true).is_empty());
        }

        let mut variants = Vec::new();
        let mut null = cipher.clone();
        null.encryption = "NULL".to_string();
        variants.push(null);
        let mut export = cipher.clone();
        export.export = true;
        variants.push(export);
        let mut low = cipher.clone();
        low.bits = 64;
        variants.push(low);
        let mut medium = cipher.clone();
        medium.bits = 128;
        variants.push(medium);
        variants.push(cipher);
        for variant in variants {
            assert!(!CipherFormatter::format_cipher(&variant, true).is_empty());
        }
    }

    #[test]
    fn detailed_format_omits_empty_metadata_and_lists_export_marker() {
        let mut cipher = tls12_aes128_gcm_cipher();
        cipher.openssl_name = "AES128-GCM-SHA256".to_string();
        cipher.iana_name = "TLS_RSA_WITH_AES_128_GCM_SHA256".to_string();
        cipher.key_exchange.clear();
        cipher.authentication.clear();
        cipher.encryption.clear();
        cipher.mac.clear();
        cipher.export = true;
        cipher.protocol.clear();

        let details = CipherFormatter::format_cipher_detailed(&cipher, false);
        assert!(!details.contains("Kx="));
        assert!(!details.contains("Au="));
        assert!(!details.contains("Enc="));
        assert!(!details.contains("Mac="));
        assert!(!details.contains("FS"));
        assert!(!details.contains("AEAD"));

        let list = CipherListFormatter::format_list(&[cipher], Protocol::TLS12, false);
        assert!(list.contains("EXPORT"));
    }

    #[test]
    fn summary_display_covers_count_rows_and_missing_preferred_cipher() {
        let mut summary = ProtocolCipherSummary {
            protocol: Protocol::TLS12,
            supported_ciphers: Vec::new(),
            server_ordered: false,
            cipher_order: crate::ciphers::tester::CipherOrder::Client,
            server_preference: Vec::new(),
            preferred_cipher: None,
            counts: Default::default(),
            avg_handshake_time_ms: None,
            failed_probes: 0,
        };
        summary.counts.total = 5;
        summary.counts.null_ciphers = 1;
        summary.counts.export_ciphers = 1;
        summary.counts.low_strength = 1;
        summary.counts.medium_strength = 1;
        summary.counts.high_strength = 1;
        summary.counts.forward_secrecy = 2;
        summary.counts.aead = 3;

        let output = summary.to_string();
        for section in [
            "NULL ciphers:   1",
            "EXPORT ciphers: 1",
            "LOW strength:   1",
            "MEDIUM strength: 1",
            "HIGH strength:  1",
            "Forward Secrecy: 2/5",
            "AEAD:            3/5",
            "Server Cipher Order: NO",
        ] {
            assert!(output.contains(section), "missing {section} in {output}");
        }

        assert!(output.contains("Server Cipher Order: NO (client preference)"));

        summary.cipher_order = CipherOrder::Undetermined;
        let output = summary.to_string();
        assert!(output.contains("Server Cipher Order: UNDETERMINED"));
        assert!(!output.contains("client preference"));

        summary.server_ordered = true;
        summary.cipher_order = CipherOrder::Server;
        let output = summary.to_string();
        assert!(output.contains("Server Cipher Order: YES"));
        assert!(!output.contains("Preferred Cipher:"));
    }

    #[test]
    fn comparison_formatter_sorts_protocols_and_handles_empty_summaries() {
        let mut summaries = std::collections::HashMap::new();
        for protocol in [
            Protocol::TLS13,
            Protocol::TLS10,
            Protocol::SSLv2,
            Protocol::TLS12,
            Protocol::SSLv3,
            Protocol::TLS11,
            Protocol::QUIC,
        ] {
            summaries.insert(
                protocol,
                ProtocolCipherSummary {
                    protocol,
                    supported_ciphers: Vec::new(),
                    server_ordered: false,
                    cipher_order: crate::ciphers::tester::CipherOrder::Client,
                    server_preference: Vec::new(),
                    preferred_cipher: None,
                    counts: Default::default(),
                    avg_handshake_time_ms: None,
                    failed_probes: 0,
                },
            );
        }

        let output = CipherComparisonFormatter::format_comparison(&summaries, false);
        let protocol_order = [
            "SSLv2", "SSLv3", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3", "QUIC",
        ];
        for pair in protocol_order.windows(2) {
            assert!(
                output.find(pair[0]).unwrap() < output.find(pair[1]).unwrap(),
                "{} should appear before {} in {output}",
                pair[0],
                pair[1]
            );
        }
        assert!(
            CipherComparisonFormatter::format_comparison(&summaries, true)
                .contains("Cipher Support Across Protocols")
        );
        assert!(
            CipherComparisonFormatter::format_comparison(&std::collections::HashMap::new(), false)
                .contains("Cipher Support Across Protocols")
        );
    }
}
