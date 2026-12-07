use super::ApplicationProtocol;

pub(super) fn protocol_from_port(port: u16) -> ApplicationProtocol {
    match port {
        21 => ApplicationProtocol::FtpStartTls,
        22 => ApplicationProtocol::Unknown,
        25 | 587 | 2525 => ApplicationProtocol::SmtpStartTls,
        80 | 8080 | 8000 => ApplicationProtocol::Http,
        110 => ApplicationProtocol::Pop3StartTls,
        143 => ApplicationProtocol::ImapStartTls,
        389 => ApplicationProtocol::LdapStartTls,
        443 | 8443 => ApplicationProtocol::Https,
        465 => ApplicationProtocol::Smtp,
        993 => ApplicationProtocol::Imap,
        995 => ApplicationProtocol::Pop3,
        3306 => ApplicationProtocol::Mysql,
        5222 => ApplicationProtocol::XmppStartTls,
        5269 => ApplicationProtocol::XmppStartTls,
        5432 => ApplicationProtocol::Postgres,
        6379 => ApplicationProtocol::Redis,
        27017 => ApplicationProtocol::MongoDB,
        _ => ApplicationProtocol::Unknown,
    }
}

pub(super) fn analyze_banner(banner: &[u8]) -> (ApplicationProtocol, f64) {
    let banner_str = String::from_utf8_lossy(banner);
    let lower = banner_str.to_lowercase();

    if lower.starts_with("220")
        && (lower.contains("smtp") || lower.contains("mail") || lower.contains("esmtp"))
    {
        return (ApplicationProtocol::SmtpStartTls, 0.95);
    }

    if lower.starts_with("+ok")
        && (lower.contains("pop3") || lower.contains("dovecot") || lower.contains("cyrus"))
    {
        return (ApplicationProtocol::Pop3StartTls, 0.95);
    }

    if lower.starts_with("* ok") && lower.contains("imap") {
        return (ApplicationProtocol::ImapStartTls, 0.95);
    }

    if lower.starts_with("220") && (lower.contains("ftp") || lower.contains("filezilla")) {
        return (ApplicationProtocol::FtpStartTls, 0.90);
    }

    if (lower.contains("<stream:stream") || lower.contains("<?xml")) && lower.contains("jabber") {
        return (ApplicationProtocol::XmppStartTls, 0.90);
    }

    // MySQL greeting: 3-byte little-endian payload length + 1-byte sequence
    // number (always 0x00 for the first server packet) + protocol version
    // (0x0a for v10) + null-terminated ASCII version string.
    //
    // S6 fix: the previous check only verified `bytes[3]==0x00 && bytes[4]==0x0a`
    // which matches any binary protocol with a nullish byte at offset 3 and
    // 0x0a at offset 4. We now also validate a plausible packet-length field
    // and that the version string at offset 5 consists of printable ASCII
    // (digits, dots, letters, hyphens) — matching real MySQL greetings like
    // "5.7.38-log" or "8.0.31".
    if banner.get(3) == Some(&0x00) && banner.get(4) == Some(&0x0a) {
        let [len_low, len_mid, len_high] = [banner[0], banner[1], banner[2]];
        let pkt_len = u32::from_le_bytes([len_low, len_mid, len_high, 0]) as usize;
        if pkt_len > 0 && pkt_len <= banner.len().saturating_sub(4) && pkt_len < 1024 {
            let packet = &banner[5..];
            let Some(version_end) = packet.iter().position(|&byte| byte == 0x00) else {
                return (ApplicationProtocol::Unknown, 0.0);
            };
            let version = &packet[..version_end];
            let version_ok = version_end + 2 <= pkt_len
                && !version.is_empty()
                && version.iter().take(32).all(|&byte| {
                    byte.is_ascii_digit()
                        || byte == b'.'
                        || byte == b'-'
                        || byte.is_ascii_alphabetic()
                });
            if version_ok {
                return (ApplicationProtocol::Mysql, 0.95);
            }
        }
    }

    if lower.starts_with("postgresql") {
        return (ApplicationProtocol::Postgres, 0.90);
    }

    if lower.starts_with("-err") || lower.starts_with("+pong") {
        return (ApplicationProtocol::Redis, 0.85);
    }

    if banner.get(..4) == Some(&[0x3a, 0x00, 0x00, 0x00]) {
        return (ApplicationProtocol::MongoDB, 0.80);
    }

    (ApplicationProtocol::Unknown, 0.0)
}

pub(super) fn extract_version(
    banner: &[u8],
    protocol: ApplicationProtocol,
) -> crate::Result<Option<String>> {
    match protocol {
        ApplicationProtocol::Smtp
        | ApplicationProtocol::SmtpStartTls
        | ApplicationProtocol::Imap
        | ApplicationProtocol::ImapStartTls
        | ApplicationProtocol::Pop3
        | ApplicationProtocol::Pop3StartTls
        | ApplicationProtocol::Ftp
        | ApplicationProtocol::FtpStartTls => {
            let s = String::from_utf8_lossy(banner);
            Ok(s.lines().next().map(|l| l.to_string()))
        }
        _ => Ok(None),
    }
}

pub(super) fn requires_starttls(protocol: ApplicationProtocol) -> bool {
    matches!(
        protocol,
        ApplicationProtocol::SmtpStartTls
            | ApplicationProtocol::ImapStartTls
            | ApplicationProtocol::Pop3StartTls
            | ApplicationProtocol::FtpStartTls
            | ApplicationProtocol::XmppStartTls
            | ApplicationProtocol::LdapStartTls
            | ApplicationProtocol::Mysql
            | ApplicationProtocol::Postgres
    )
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    /// Build a MySQL-shaped banner as an ASCII-safe &str (no bytes >= 0x80).
    fn mysql_banner_str(version: &str) -> String {
        let mut out = String::new();
        let payload_len = 1 + version.len() + 1; // proto + version + NUL
        out.push((payload_len & 0x7f) as u8 as char);
        out.push(0u8 as char);
        out.push(0u8 as char);
        out.push(0u8 as char); // sequence
        out.push(0x0au8 as char); // protocol v10
        out.push_str(version);
        out.push(0u8 as char);
        out.push_str("   "); // pad to >10 bytes
        out
    }

    #[test]
    fn test_mysql_detection_accepts_realistic_banner() {
        for version in ["8.0.31", "5.7.38-log"] {
            let banner = mysql_banner_str(version);
            let (proto, conf) = analyze_banner(banner.as_bytes());
            assert_eq!(proto, ApplicationProtocol::Mysql, "version {version}");
            assert!(conf >= 0.90);
        }
    }

    #[test]
    fn test_mysql_detection_rejects_binary_protocol_with_incidental_bytes() {
        // S6 regression: a banner where byte[3]==0x00 and byte[4]==0x0a but
        // byte[5..] contains non-version-string bytes (BEL, bare control
        // characters) must NOT be classified as MySQL. Previously the
        // two-byte check alone would false-positive on any binary protocol
        // with a coincidental 0x00/0x0a pair.
        let mut bogus = String::new();
        bogus.push(0x05u8 as char); // payload_len[0] = 5 (plausible)
        bogus.push(0u8 as char);
        bogus.push(0u8 as char);
        bogus.push(0u8 as char); // sequence=0x00
        bogus.push(0x0au8 as char); // 0x0a at offset 4 (coincidence)
        for _ in 0..8 {
            bogus.push(0x07u8 as char); // BEL bytes — not version chars
        }
        let (proto, _conf) = analyze_banner(bogus.as_bytes());
        assert_ne!(
            proto,
            ApplicationProtocol::Mysql,
            "non-MySQL banner with coincidental header bytes must not match"
        );
    }

    #[test]
    fn test_mysql_detection_rejects_missing_version_string() {
        let banner = [0x01, 0x00, 0x00, 0x00, 0x0a];
        let (proto, _conf) = analyze_banner(&banner);
        assert_eq!(proto, ApplicationProtocol::Unknown);
    }

    #[test]
    fn test_mysql_detection_rejects_version_outside_declared_packet_length() {
        let banner = [0x02, 0x00, 0x00, 0x00, 0x0a, b'8', 0x00];
        let (proto, _conf) = analyze_banner(&banner);
        assert_eq!(proto, ApplicationProtocol::Unknown);
    }

    #[test]
    fn test_mysql_detection_rejects_truncated_packet_without_version_nul() {
        let banner = [0x06, 0x00, 0x00, 0x00, 0x0a, b'8'];
        let (proto, _conf) = analyze_banner(&banner);
        assert_eq!(proto, ApplicationProtocol::Unknown);
    }

    #[test]
    fn test_extract_version_uses_first_line_for_text_banners_with_binary_tail() {
        let banner = b"220 smtp.example ESMTP ready\r\n\xff\xfe";
        let version = extract_version(banner, ApplicationProtocol::SmtpStartTls)
            .expect("valid first banner line should not fail on binary tail");

        assert_eq!(version.as_deref(), Some("220 smtp.example ESMTP ready"));
    }

    #[test]
    fn protocol_from_port_maps_known_services_and_unknown_ports() {
        let cases = [
            (21, ApplicationProtocol::FtpStartTls),
            (22, ApplicationProtocol::Unknown),
            (25, ApplicationProtocol::SmtpStartTls),
            (587, ApplicationProtocol::SmtpStartTls),
            (2525, ApplicationProtocol::SmtpStartTls),
            (80, ApplicationProtocol::Http),
            (8080, ApplicationProtocol::Http),
            (8000, ApplicationProtocol::Http),
            (110, ApplicationProtocol::Pop3StartTls),
            (143, ApplicationProtocol::ImapStartTls),
            (389, ApplicationProtocol::LdapStartTls),
            (443, ApplicationProtocol::Https),
            (8443, ApplicationProtocol::Https),
            (465, ApplicationProtocol::Smtp),
            (993, ApplicationProtocol::Imap),
            (995, ApplicationProtocol::Pop3),
            (3306, ApplicationProtocol::Mysql),
            (5222, ApplicationProtocol::XmppStartTls),
            (5269, ApplicationProtocol::XmppStartTls),
            (5432, ApplicationProtocol::Postgres),
            (6379, ApplicationProtocol::Redis),
            (27017, ApplicationProtocol::MongoDB),
            (0, ApplicationProtocol::Unknown),
        ];

        for (port, expected) in cases {
            assert_eq!(protocol_from_port(port), expected, "port {port}");
        }
    }

    #[test]
    fn analyze_banner_classifies_text_and_binary_protocols() {
        let mongo = [0x3a, 0x00, 0x00, 0x00];
        let cases: &[(&[u8], ApplicationProtocol, f64)] = &[
            (
                b"220 mail.example ESMTP ready",
                ApplicationProtocol::SmtpStartTls,
                0.95,
            ),
            (
                b"+OK Dovecot POP3 ready",
                ApplicationProtocol::Pop3StartTls,
                0.95,
            ),
            (
                b"+OK Dovecot ready",
                ApplicationProtocol::Pop3StartTls,
                0.95,
            ),
            (b"+OK Cyrus ready", ApplicationProtocol::Pop3StartTls, 0.95),
            (
                b"* OK IMAP4rev1 ready",
                ApplicationProtocol::ImapStartTls,
                0.95,
            ),
            (
                b"220 ftp.example FTP server",
                ApplicationProtocol::FtpStartTls,
                0.90,
            ),
            (
                b"220 FileZilla Server ready",
                ApplicationProtocol::FtpStartTls,
                0.90,
            ),
            (
                b"220 ProFTPD server ready",
                ApplicationProtocol::FtpStartTls,
                0.90,
            ),
            (
                b"220 unknown service ready",
                ApplicationProtocol::Unknown,
                0.0,
            ),
            (
                b"<stream:stream jabber:server>",
                ApplicationProtocol::XmppStartTls,
                0.90,
            ),
            (
                b"<?xml version='1.0'?> jabber",
                ApplicationProtocol::XmppStartTls,
                0.90,
            ),
            (b"PostgreSQL 16", ApplicationProtocol::Postgres, 0.90),
            (b"-ERR unknown command", ApplicationProtocol::Redis, 0.85),
            (b"+PONG", ApplicationProtocol::Redis, 0.85),
            (&mongo, ApplicationProtocol::MongoDB, 0.80),
            (&[0xff, 0x00], ApplicationProtocol::Unknown, 0.0),
            (b"SSH-2.0-OpenSSH_9.6", ApplicationProtocol::Unknown, 0.0),
        ];

        for (banner, expected, confidence) in cases {
            assert_eq!(analyze_banner(banner), (*expected, *confidence));
        }
    }

    #[test]
    fn starttls_requirement_matches_protocol_capabilities() {
        for protocol in [
            ApplicationProtocol::SmtpStartTls,
            ApplicationProtocol::ImapStartTls,
            ApplicationProtocol::Pop3StartTls,
            ApplicationProtocol::FtpStartTls,
            ApplicationProtocol::XmppStartTls,
            ApplicationProtocol::LdapStartTls,
            ApplicationProtocol::Mysql,
            ApplicationProtocol::Postgres,
        ] {
            assert!(requires_starttls(protocol), "{protocol:?}");
        }

        for protocol in [
            ApplicationProtocol::Http,
            ApplicationProtocol::Https,
            ApplicationProtocol::Smtp,
            ApplicationProtocol::Imap,
            ApplicationProtocol::Pop3,
            ApplicationProtocol::Ftp,
            ApplicationProtocol::Xmpp,
            ApplicationProtocol::Ldap,
            ApplicationProtocol::Redis,
            ApplicationProtocol::MongoDB,
            ApplicationProtocol::Unknown,
        ] {
            assert!(!requires_starttls(protocol), "{protocol:?}");
        }
    }

    #[test]
    fn extract_version_supports_text_protocols_and_ignores_binary_protocols() {
        let banner = b"220 mail.example ESMTP ready\r\nignored second line";
        for protocol in [
            ApplicationProtocol::Smtp,
            ApplicationProtocol::SmtpStartTls,
            ApplicationProtocol::Imap,
            ApplicationProtocol::ImapStartTls,
            ApplicationProtocol::Pop3,
            ApplicationProtocol::Pop3StartTls,
            ApplicationProtocol::Ftp,
            ApplicationProtocol::FtpStartTls,
        ] {
            assert_eq!(
                extract_version(banner, protocol).unwrap().as_deref(),
                Some("220 mail.example ESMTP ready")
            );
        }

        assert_eq!(
            extract_version(banner, ApplicationProtocol::Postgres).unwrap(),
            None
        );
    }
}
