// Output module - Output formatting (JSON, CSV, HTML, Terminal)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Terminal,
    JSON,
    JSONPretty,
    CSV,
    HTML,
    Log,
}

pub(crate) mod certificate_tables;
pub(crate) mod cipher_tables;
pub mod csv;
pub(crate) mod delegated_credential_tables;
pub(crate) mod ech_tables;
pub mod hello_export;
pub mod html;
pub(crate) mod http_tables;
pub mod json;
pub mod junit;
pub(crate) mod mail_security_tables;
pub(crate) mod multi_ip_tables;
pub mod multi_ip_terminal;
pub(crate) mod pqc_tables;
pub mod probe_status;
pub mod sarif;
pub mod scanner_formatter;
pub mod schema;
pub(crate) mod tls_detail_tables;
pub mod xml;

// MEDIUM PRIORITY Features (11-15)
pub mod dns_only;
pub mod response_only;

// Re-export ScannerFormatter for easy access
pub use scanner_formatter::ScannerFormatter;

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_output_format_traits() {
        for (format, debug) in [
            (OutputFormat::Terminal, "Terminal"),
            (OutputFormat::JSON, "JSON"),
            (OutputFormat::JSONPretty, "JSONPretty"),
            (OutputFormat::CSV, "CSV"),
            (OutputFormat::HTML, "HTML"),
            (OutputFormat::Log, "Log"),
        ] {
            let copied = format;
            assert_eq!(format, copied);
            assert_eq!(format!("{format:?}"), debug);
        }

        assert_ne!(OutputFormat::JSON, OutputFormat::CSV);
    }
}
