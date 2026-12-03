// Nmap Greppable Format Parser
// Parses nmap -oG output format

use crate::utils::network::{canonical_target, parse_port};
use crate::{Result, TlsError};

/// Nmap target from greppable output
#[derive(Debug, Clone)]
pub struct NmapTarget {
    pub hostname: String,
    pub ip: String,
    pub port: u16,
    pub protocol: String,
    pub state: String,
}

/// Nmap greppable format parser
pub struct NmapParser;

impl NmapParser {
    /// Parse nmap greppable output content
    pub fn parse_content(content: &str) -> Result<Vec<NmapTarget>> {
        let mut targets = Vec::new();

        for line in content.lines() {
            // Skip comments and empty lines
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }

            // Parse Host line
            // Format: Host: IP (HOSTNAME) Status: STATE
            // Ports: PORT/STATE/PROTOCOL/OWNER/SERVICE/RPC/VERSION
            if line.starts_with("Host:")
                && let Some(parsed_targets) = Self::parse_host_line(line)?
            {
                targets.extend(parsed_targets);
            }
        }

        Ok(targets)
    }

    /// Parse a single host line
    fn parse_host_line(line: &str) -> Result<Option<Vec<NmapTarget>>> {
        // Extract IP and hostname
        let mut parts = line.split_whitespace();
        parts.next().ok_or_else(|| TlsError::ParseError {
            message: "Nmap host line missing Host marker".to_string(),
        })?;
        let ip = parts
            .next()
            .ok_or_else(|| TlsError::ParseError {
                message: "Nmap host line missing IP address".to_string(),
            })?
            .to_string();

        let hostname = if let Some(host_part) = parts.next().filter(|part| part.starts_with('(')) {
            let parsed_hostname = host_part.trim_matches(|c| c == '(' || c == ')');
            if parsed_hostname.is_empty() {
                ip.clone()
            } else {
                parsed_hostname.to_string()
            }
        } else {
            ip.clone()
        };

        // Find Ports: section
        let Some(ports_section) = line.split("Ports:").nth(1) else {
            return Ok(None);
        };

        // Parse each port entry
        let mut targets = Vec::new();
        for port_entry in ports_section.split(',') {
            let port_entry = port_entry.trim();
            if port_entry.is_empty() {
                continue;
            }
            let mut port_parts = port_entry.trim().split('/');
            let (Some(port), Some(state), Some(protocol)) =
                (port_parts.next(), port_parts.next(), port_parts.next())
            else {
                return Err(TlsError::ParseError {
                    message: format!("Invalid Nmap port entry: {port_entry}"),
                });
            };
            let port = parse_port(port).map_err(|_| TlsError::ParseError {
                message: format!("Invalid Nmap port value: {port}"),
            })?;
            let state = state.to_string();
            let protocol = protocol.to_string();

            // Only include open ports
            if state == "open" {
                targets.push(NmapTarget {
                    hostname: hostname.clone(),
                    ip: ip.clone(),
                    port,
                    protocol,
                    state,
                });
            }
        }

        Ok(Some(targets))
    }

    /// Convert nmap targets to target strings for CipherRun
    pub fn to_target_strings(targets: &[NmapTarget]) -> Vec<String> {
        targets
            .iter()
            .filter(|t| t.protocol == "tcp") // Only TCP ports
            .map(|t| canonical_target(&t.hostname, t.port))
            .collect()
    }

    /// Filter targets by port (e.g., only HTTPS 443, SMTPS 465, etc.)
    pub fn filter_by_ports(targets: &[NmapTarget], ports: &[u16]) -> Vec<NmapTarget> {
        targets
            .iter()
            .filter(|t| ports.contains(&t.port))
            .cloned()
            .collect()
    }

    /// Get TLS/SSL ports from targets
    pub fn get_tls_ports(targets: &[NmapTarget]) -> Vec<NmapTarget> {
        // Common TLS/SSL ports
        let tls_ports = vec![
            443,  // HTTPS
            465,  // SMTPS
            587,  // SMTP STARTTLS
            993,  // IMAPS
            995,  // POP3S
            3306, // MySQL
            5432, // PostgreSQL
            636,  // LDAPS
            8443, // HTTPS alt
        ];

        Self::filter_by_ports(targets, &tls_ports)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_content() {
        let content = r#"# Nmap 7.80 scan
Host: 192.168.1.1 (example.com)	Status: Up
Host: 192.168.1.1 (example.com)	Ports: 443/open/tcp//https///	Ignored State: closed (999)
"#;

        let targets = NmapParser::parse_content(content).expect("test assertion should succeed");
        assert!(!targets.is_empty());
    }

    #[test]
    fn test_to_target_strings() {
        let targets = vec![NmapTarget {
            hostname: "example.com".to_string(),
            ip: "192.168.1.1".to_string(),
            port: 443,
            protocol: "tcp".to_string(),
            state: "open".to_string(),
        }];

        let strings = NmapParser::to_target_strings(&targets);
        assert_eq!(strings[0], "example.com:443");
    }

    #[test]
    fn test_to_target_strings_brackets_ipv6() {
        let targets = vec![
            NmapTarget {
                hostname: "2001:db8::1".to_string(),
                ip: "2001:db8::1".to_string(),
                port: 443,
                protocol: "tcp".to_string(),
                state: "open".to_string(),
            },
            NmapTarget {
                hostname: "example.com".to_string(),
                ip: "192.168.1.1".to_string(),
                port: 8443,
                protocol: "tcp".to_string(),
                state: "open".to_string(),
            },
        ];

        let strings = NmapParser::to_target_strings(&targets);
        assert_eq!(
            strings,
            vec![
                "[2001:db8::1]:443".to_string(),
                "example.com:8443".to_string()
            ]
        );
    }

    #[test]
    fn test_filter_by_ports() {
        let targets = vec![
            NmapTarget {
                hostname: "example.com".to_string(),
                ip: "192.168.1.1".to_string(),
                port: 443,
                protocol: "tcp".to_string(),
                state: "open".to_string(),
            },
            NmapTarget {
                hostname: "example.com".to_string(),
                ip: "192.168.1.1".to_string(),
                port: 80,
                protocol: "tcp".to_string(),
                state: "open".to_string(),
            },
        ];

        let filtered = NmapParser::filter_by_ports(&targets, &[443]);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].port, 443);
    }

    #[test]
    fn test_parse_host_line_uses_ip_when_hostname_missing() {
        let line = "Host: 10.0.0.1 Ports: 443/open/tcp//https///";
        let targets = NmapParser::parse_host_line(line)
            .expect("should parse")
            .expect("host line should contain ports");
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].hostname, "10.0.0.1");
    }

    #[test]
    fn test_parse_host_line_uses_ip_when_hostname_is_empty_parentheses() {
        let line = "Host: 10.0.0.1 () Ports: 443/open/tcp//https///";
        let targets = NmapParser::parse_host_line(line)
            .expect("should parse")
            .expect("host line should contain ports");
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].hostname, "10.0.0.1");
    }

    #[test]
    fn test_parse_host_line_skips_closed_ports() {
        let line = "Host: 10.0.0.2 Ports: 443/closed/tcp//https///";
        let targets = NmapParser::parse_host_line(line)
            .expect("should parse")
            .expect("host line should contain ports");
        assert!(targets.is_empty());
    }

    #[test]
    fn test_parse_host_line_missing_ports_section() {
        let line = "Host: 10.0.0.3 (example.com) Status: Up";
        let targets = NmapParser::parse_host_line(line).expect("status line should parse");
        assert!(targets.is_none());
    }

    #[test]
    fn test_parse_host_line_requires_marker_and_ip() {
        assert!(
            NmapParser::parse_host_line("")
                .expect_err("missing marker should fail")
                .to_string()
                .contains("missing Host marker")
        );
        assert!(
            NmapParser::parse_host_line("Host:")
                .expect_err("missing IP should fail")
                .to_string()
                .contains("missing IP address")
        );
    }

    #[test]
    fn test_parse_content_ignores_unrelated_lines_and_empty_port_entries() {
        let content = "not an nmap host line\nHost: 10.0.0.5 Ports: 443/open/tcp, , 80/open/tcp";
        let targets = NmapParser::parse_content(content).expect("content should parse");

        assert_eq!(
            targets.iter().map(|target| target.port).collect::<Vec<_>>(),
            [443, 80]
        );
    }

    #[test]
    fn test_parse_host_line_invalid_port_entries_fail() {
        for (line, expected) in [
            (
                "Host: 10.0.0.4 (example.com) Ports: abc/open/tcp//https///",
                "Invalid Nmap port value",
            ),
            (
                "Host: 10.0.0.4 (example.com) Ports: 0/open/tcp//unknown///",
                "Invalid Nmap port value",
            ),
            (
                "Host: 10.0.0.4 (example.com) Ports: abc/open/tcp//bad///, 443/open/tcp//https///",
                "Invalid Nmap port value",
            ),
            (
                "Host: 10.0.0.4 (example.com) Ports: 443/open",
                "Invalid Nmap port entry",
            ),
        ] {
            let err = NmapParser::parse_host_line(line).expect_err("invalid port should fail");
            assert!(err.to_string().contains(expected), "{line}");
        }
    }

    #[test]
    fn test_to_target_strings_filters_udp() {
        let targets = vec![
            NmapTarget {
                hostname: "example.com".to_string(),
                ip: "192.168.1.1".to_string(),
                port: 443,
                protocol: "udp".to_string(),
                state: "open".to_string(),
            },
            NmapTarget {
                hostname: "example.com".to_string(),
                ip: "192.168.1.1".to_string(),
                port: 443,
                protocol: "tcp".to_string(),
                state: "open".to_string(),
            },
        ];

        let strings = NmapParser::to_target_strings(&targets);
        assert_eq!(strings, vec!["example.com:443".to_string()]);
    }

    #[test]
    fn test_get_tls_ports_filters() {
        let targets = vec![
            NmapTarget {
                hostname: "example.com".to_string(),
                ip: "192.168.1.1".to_string(),
                port: 443,
                protocol: "tcp".to_string(),
                state: "open".to_string(),
            },
            NmapTarget {
                hostname: "example.com".to_string(),
                ip: "192.168.1.1".to_string(),
                port: 80,
                protocol: "tcp".to_string(),
                state: "open".to_string(),
            },
            NmapTarget {
                hostname: "example.com".to_string(),
                ip: "192.168.1.1".to_string(),
                port: 993,
                protocol: "tcp".to_string(),
                state: "open".to_string(),
            },
        ];

        let filtered = NmapParser::get_tls_ports(&targets);
        let ports: Vec<u16> = filtered.iter().map(|t| t.port).collect();
        assert_eq!(ports, vec![443, 993]);
    }

    #[test]
    fn test_parse_content_multiple_ports() {
        let content = r#"Host: 10.0.0.1 (example.com)	Ports: 443/open/tcp//https///, 80/closed/tcp//http///
Host: 10.0.0.2 (other)	Ports: 993/open/tcp//imaps///"#;

        let targets = NmapParser::parse_content(content).expect("test assertion should succeed");
        assert_eq!(targets.len(), 2);
        assert!(targets.iter().any(|t| t.port == 443));
        assert!(targets.iter().any(|t| t.port == 993));
    }

    #[test]
    fn test_filter_by_ports_empty_list() {
        let targets = vec![NmapTarget {
            hostname: "example.com".to_string(),
            ip: "192.168.1.1".to_string(),
            port: 443,
            protocol: "tcp".to_string(),
            state: "open".to_string(),
        }];

        let filtered = NmapParser::filter_by_ports(&targets, &[]);
        assert!(filtered.is_empty());
    }
}
