use super::ValidationError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Check if IP address is private/internal (SSRF prevention)
///
/// # Security Requirements
/// - Prevents SSRF attacks by blocking private IP ranges
/// - Blocks every block the IANA IPv4 and IPv6 Special-Purpose Address
///   Registries mark "Globally Reachable: False" (a more specific entry
///   marked True, such as the PCP/TURN anycast addresses, stays reachable),
///   plus transition prefixes that embed a non-public IPv4 address
/// - OWASP A10:2021 - Server-Side Request Forgery
pub fn is_private_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ipv4) => is_private_ipv4(ipv4),
        IpAddr::V6(ipv6) => is_private_ipv6(ipv6),
    }
}

/// Check if IPv4 address is private/internal
fn is_private_ipv4(ip: &Ipv4Addr) -> bool {
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_multicast()
        // "This host on this network" (0.0.0.0/8, RFC 1122). is_unspecified()
        // only matches 0.0.0.0 exactly, but Linux routes the whole /8 to the
        // local host, so e.g. http://0.0.0.1/ reaches a local service — an SSRF
        // blocklist bypass. Block the entire range.
        || ip.octets()[0] == 0
        // Reserved (240.0.0.0/4)
        || ip.octets()[0] >= 240
        // Carrier-grade NAT (100.64.0.0/10, RFC 6598)
        || (ip.octets()[0] == 100 && ip.octets()[1] >= 64 && ip.octets()[1] <= 127)
        // Benchmarking range (198.18.0.0/15, RFC 2544)
        || (ip.octets()[0] == 198 && (ip.octets()[1] == 18 || ip.octets()[1] == 19))
        || is_ietf_protocol_assignment_v4(ip)
        // 6a44-relay anycast address (192.88.99.2/32, RFC 6751)
        || ip.octets() == [192, 88, 99, 2]
}

/// IETF Protocol Assignments (192.0.0.0/24, RFC 6890) are not globally
/// reachable, except the Port Control Protocol (192.0.0.9, RFC 7723) and
/// TURN (192.0.0.10, RFC 8155) anycast addresses.
fn is_ietf_protocol_assignment_v4(ip: &Ipv4Addr) -> bool {
    let [a, b, c, d] = ip.octets();
    a == 192 && b == 0 && c == 0 && d != 9 && d != 10
}

/// Whether `ip` lies in `prefix`/`length`.
fn in_ipv6_prefix(ip: &Ipv6Addr, prefix: u128, length: u32) -> bool {
    let mask = u128::MAX << (128 - length);
    u128::from(*ip) & mask == prefix
}

/// IETF Protocol Assignments (2001::/23, RFC 2928) are not globally
/// reachable unless a more specific IANA entry says so: the PCP, TURN and
/// DNS-SD SRP anycast addresses, AMT (2001:3::/32), AS112-v6
/// (2001:4:112::/48), ORCHIDv2 (2001:20::/28) and Drone Remote ID
/// (2001:30::/28).
fn is_ietf_protocol_assignment_v6(ip: &Ipv6Addr) -> bool {
    const GLOBALLY_REACHABLE: [(u128, u32); 7] = [
        (0x2001_0001_0000_0000_0000_0000_0000_0001, 128),
        (0x2001_0001_0000_0000_0000_0000_0000_0002, 128),
        (0x2001_0001_0000_0000_0000_0000_0000_0003, 128),
        (0x2001_0003_0000_0000_0000_0000_0000_0000, 32),
        (0x2001_0004_0112_0000_0000_0000_0000_0000, 48),
        (0x2001_0020_0000_0000_0000_0000_0000_0000, 28),
        (0x2001_0030_0000_0000_0000_0000_0000_0000, 28),
    ];
    in_ipv6_prefix(ip, 0x2001 << 112, 23)
        && !GLOBALLY_REACHABLE
            .iter()
            .any(|(prefix, length)| in_ipv6_prefix(ip, *prefix, *length))
}

/// Check if IPv6 address is private/internal
fn is_private_ipv6(ip: &Ipv6Addr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // Unique local (fc00::/7, RFC 4193)
        || (ip.segments()[0] & 0xfe00) == 0xfc00
        // Link-local (fe80::/10, RFC 4291)
        || (ip.segments()[0] & 0xffc0) == 0xfe80
        // Documentation (2001:db8::/32, RFC 3849)
        || (ip.segments()[0] == 0x2001 && ip.segments()[1] == 0x0db8)
        // Discard-only prefix (100::/64, RFC 6666)
        || (ip.segments()[0] == 0x0100
            && ip.segments()[1] == 0
            && ip.segments()[2] == 0
            && ip.segments()[3] == 0)
        // Dummy IPv6 prefix (100:0:0:1::/64, RFC 9780)
        || in_ipv6_prefix(ip, 0x0100_0000_0000_0001 << 64, 64)
        // IETF Protocol Assignments (2001::/23), which hold benchmarking
        // (2001:2::/48, RFC 5180) and Teredo (2001::/32, RFC 4380; the
        // registry says N/A, transition tunnels stay non-public targets)
        || is_ietf_protocol_assignment_v6(ip)
        // Documentation (3fff::/20, RFC 9637)
        || in_ipv6_prefix(ip, 0x3fff << 112, 20)
        // Segment Routing (SRv6) SIDs (5f00::/16, RFC 9602)
        || ip.segments()[0] == 0x5f00
        // IPv4-mapped IPv6 addresses (::ffff:x.x.x.x)
        || is_ipv4_mapped_private(ip)
        // IPv4-compatible IPv6 addresses (::x.x.x.x, deprecated)
        || is_ipv4_compatible_ipv6(ip)
        // 6to4 addresses (2002:V4ADDR::/48) can embed private IPv4 targets.
        || is_6to4_private(ip)
        // NAT64 translates these to IPv4, so they can reach private IPv4 hosts.
        || is_nat64_private(ip)
        // Deprecated site-local addresses (fec0::/10, RFC 3879)
        || (ip.segments()[0] & 0xffc0) == 0xfec0
}

/// Check if IPv6 address is IPv4-mapped (::ffff:x.x.x.x) AND the embedded IPv4 is private
fn is_ipv4_mapped_private(ip: &Ipv6Addr) -> bool {
    let segments = ip.segments();
    if segments[0] == 0
        && segments[1] == 0
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0xffff
    {
        let ipv4_addr = Ipv4Addr::new(
            (segments[6] >> 8) as u8,
            (segments[6] & 0xff) as u8,
            (segments[7] >> 8) as u8,
            (segments[7] & 0xff) as u8,
        );
        is_private_ipv4(&ipv4_addr)
    } else {
        false
    }
}

/// Check if IPv6 address is IPv4-compatible (::x.x.x.x, deprecated)
///
/// Only marks as private if the embedded IPv4 address is private.
fn is_ipv4_compatible_ipv6(ip: &Ipv6Addr) -> bool {
    let segments = ip.segments();
    let all_zero_prefix = segments[0] == 0
        && segments[1] == 0
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0;

    if !all_zero_prefix {
        return false;
    }

    let ipv4_addr = Ipv4Addr::new(
        (segments[6] >> 8) as u8,
        (segments[6] & 0xff) as u8,
        (segments[7] >> 8) as u8,
        (segments[7] & 0xff) as u8,
    );

    is_private_ipv4(&ipv4_addr)
}

/// Check if IPv6 address is a 6to4 address (2002::/16) embedding a private IPv4.
fn is_6to4_private(ip: &Ipv6Addr) -> bool {
    let segments = ip.segments();
    if segments[0] != 0x2002 {
        return false;
    }

    let ipv4_addr = Ipv4Addr::new(
        (segments[1] >> 8) as u8,
        (segments[1] & 0xff) as u8,
        (segments[2] >> 8) as u8,
        (segments[2] & 0xff) as u8,
    );

    is_private_ipv4(&ipv4_addr)
}

/// Check if IPv6 address is a NAT64 address that reaches a non-public IPv4 host.
///
/// The well-known prefix 64:ff9b::/96 (RFC 6052) embeds the IPv4 address in
/// the last 32 bits. The local-use prefix 64:ff9b:1::/48 (RFC 8215) is not
/// globally reachable and its embedding is set by local policy, so the whole
/// prefix is blocked.
fn is_nat64_private(ip: &Ipv6Addr) -> bool {
    let segments = ip.segments();
    if segments[0] != 0x0064 || segments[1] != 0xff9b {
        return false;
    }
    if segments[2] == 0x0001 {
        return true;
    }
    if segments[2..6].iter().any(|segment| *segment != 0) {
        return false;
    }

    let ipv4_addr = Ipv4Addr::new(
        (segments[6] >> 8) as u8,
        (segments[6] & 0xff) as u8,
        (segments[7] >> 8) as u8,
        (segments[7] & 0xff) as u8,
    );

    is_private_ipv4(&ipv4_addr)
}

/// Validate resolved IP addresses against SSRF rules.
///
/// This function MUST be called after DNS resolution to prevent DNS rebinding attacks.
pub fn validate_resolved_ips(
    ips: &[IpAddr],
    allow_private_ips: bool,
) -> std::result::Result<(), ValidationError> {
    if allow_private_ips {
        return Ok(());
    }

    for ip in ips {
        if is_private_ip(ip) {
            return Err(ValidationError::SsrfAttempt(format!(
                "DNS resolution returned private IP address (DNS rebinding attack): {}",
                ip
            )));
        }
    }

    Ok(())
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_private_ipv4() {
        assert!(is_private_ip(&"127.0.0.1".parse().unwrap()));
        assert!(is_private_ip(&"10.0.0.1".parse().unwrap()));
        assert!(is_private_ip(&"172.16.0.1".parse().unwrap()));
        assert!(is_private_ip(&"192.168.1.1".parse().unwrap()));
        assert!(is_private_ip(&"169.254.1.1".parse().unwrap()));
        assert!(is_private_ip(&"100.64.0.1".parse().unwrap()));
        assert!(is_private_ip(&"198.18.0.1".parse().unwrap()));
        assert!(is_private_ip(&"198.19.255.255".parse().unwrap()));

        assert!(!is_private_ip(&"8.8.8.8".parse().unwrap()));
        assert!(!is_private_ip(&"1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn test_is_private_ipv4_blocks_zero_prefix_range() {
        // 0.0.0.0/8 ("this host", RFC 1122) is routed to the local host on
        // Linux, so the whole block must be treated as private to prevent an
        // SSRF blocklist bypass via e.g. http://0.0.0.1/.
        assert!(is_private_ip(&"0.0.0.1".parse().unwrap()));
        assert!(is_private_ip(&"0.0.0.255".parse().unwrap()));
        assert!(is_private_ip(&"0.1.2.3".parse().unwrap()));
        assert!(
            is_private_ip(&"0.0.0.0".parse().unwrap()),
            "0.0.0.0 (unspecified) should be private"
        );
    }

    #[test]
    fn test_is_private_ipv6() {
        assert!(is_private_ip(&"::1".parse().unwrap()));
        assert!(is_private_ip(&"fe80::1".parse().unwrap()));
        assert!(is_private_ip(&"fc00::1".parse().unwrap()));
        assert!(is_private_ip(&"2001:db8::1".parse().unwrap()));
        assert!(is_private_ip(&"100::1".parse().unwrap()));
        assert!(is_private_ip(&"2001:2::1".parse().unwrap()));

        assert!(!is_private_ip(&"2001:4860:4860::8888".parse().unwrap()));
    }

    #[test]
    fn test_is_private_ipv6_ipv4_mapped() {
        assert!(
            is_private_ip(&"::ffff:127.0.0.1".parse().unwrap()),
            "::ffff:127.0.0.1 (IPv4-mapped loopback) should be private"
        );
        assert!(
            is_private_ip(&"::ffff:10.0.0.1".parse().unwrap()),
            "::ffff:10.0.0.1 (IPv4-mapped private) should be private"
        );
        assert!(
            is_private_ip(&"::ffff:192.168.1.1".parse().unwrap()),
            "::ffff:192.168.1.1 (IPv4-mapped private) should be private"
        );
        assert!(
            is_private_ip(&"::ffff:172.16.0.1".parse().unwrap()),
            "::ffff:172.16.0.1 (IPv4-mapped private) should be private"
        );

        assert!(
            !is_private_ip(&"::ffff:8.8.8.8".parse().unwrap()),
            "::ffff:8.8.8.8 (IPv4-mapped public) should NOT be private"
        );
        assert!(
            !is_private_ip(&"::ffff:1.1.1.1".parse().unwrap()),
            "::ffff:1.1.1.1 (IPv4-mapped public) should NOT be private"
        );
    }

    #[test]
    fn test_is_private_ipv6_ipv4_compatible() {
        assert!(
            is_private_ip(&"::192.168.1.1".parse().unwrap()),
            "::192.168.1.1 (IPv4-compatible) should be private"
        );
        assert!(
            is_private_ip(&"::10.0.0.1".parse().unwrap()),
            "::10.0.0.1 (IPv4-compatible) should be private"
        );
    }

    #[test]
    fn test_is_private_ipv6_6to4_private_embedded_ipv4() {
        assert!(
            is_private_ip(&"2002:7f00:1::".parse().unwrap()),
            "6to4 address embedding 127.0.0.1 should be private"
        );
        assert!(
            is_private_ip(&"2002:c0a8:101::".parse().unwrap()),
            "6to4 address embedding 192.168.1.1 should be private"
        );
        assert!(
            !is_private_ip(&"2002:0808:0808::".parse().unwrap()),
            "6to4 address embedding public 8.8.8.8 should not be private"
        );
    }

    #[test]
    fn test_is_private_ipv6_nat64_private_embedded_ipv4() {
        for private in [
            "64:ff9b::7f00:1",
            "64:ff9b::a00:1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::808:808",
        ] {
            assert!(
                is_private_ip(&private.parse().unwrap()),
                "NAT64 address {private} reaches a non-public IPv4 host"
            );
        }
        for public in ["64:ff9b::808:808", "64:ff9b:0:0:1::a00:1", "64:ff9a::a00:1"] {
            assert!(
                !is_private_ip(&public.parse().unwrap()),
                "{public} does not embed a non-public IPv4 host"
            );
        }
    }

    #[test]
    fn test_is_private_ipv6_teredo_prefix() {
        assert!(
            is_private_ip(&"2001:0:4136:e378:8000:63bf:3fff:fdd2".parse().unwrap()),
            "Teredo transition addresses should not bypass SSRF filtering"
        );
    }

    #[test]
    fn test_special_purpose_registry_blocks_follow_globally_reachable() {
        // IANA IPv4/IPv6 Special-Purpose Address Registries, "Globally
        // Reachable" column: False blocks are private, a more specific True
        // entry inside a False block stays public.
        for private in [
            "192.0.0.0",
            "192.0.0.1",
            "192.0.0.8",
            "192.0.0.11",
            "192.0.0.170",
            "192.0.0.171",
            "192.0.0.255",
            "192.88.99.2",
            "::ffff:192.0.0.8",
            "100:0:0:1::1",
            "2001:1::4",
            "2001:2::1",
            "2001:4::1",
            "2001:10::1",
            "2001:1ff:ffff::1",
            "3fff::1",
            "3fff:fff:ffff::1",
            "5f00::1",
        ] {
            assert!(
                is_private_ip(&private.parse().unwrap()),
                "{private} is not globally reachable"
            );
        }
        for public in [
            "192.0.0.9",
            "192.0.0.10",
            "192.0.1.1",
            "192.88.99.1",
            "2001:1::1",
            "2001:1::2",
            "2001:1::3",
            "2001:3::1",
            "2001:4:112::1",
            "2001:20::1",
            "2001:3f:ffff::1",
            "2001:200::1",
            "3fff:1000::1",
            "100:0:0:2::1",
            "5f01::1",
        ] {
            assert!(
                !is_private_ip(&public.parse().unwrap()),
                "{public} is globally reachable"
            );
        }
    }

    #[test]
    fn test_is_private_ipv6_site_local() {
        assert!(
            is_private_ip(&"fec0::1".parse().unwrap()),
            "fec0::1 (deprecated site-local) should be private"
        );
        assert!(
            is_private_ip(&"fec0:0:0:ffff::1".parse().unwrap()),
            "fec0:0:0:ffff::1 should be private"
        );
    }

    #[test]
    fn test_validate_resolved_ips_rejects_private() {
        let private_ips: Vec<IpAddr> = vec![
            "127.0.0.1".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            "192.168.1.1".parse().unwrap(),
        ];

        let result = validate_resolved_ips(&private_ips, false);
        assert!(result.is_err());
        assert!(matches!(result, Err(ValidationError::SsrfAttempt(_))));

        let public_ips: Vec<IpAddr> = vec!["8.8.8.8".parse().unwrap(), "1.1.1.1".parse().unwrap()];
        let result = validate_resolved_ips(&public_ips, false);
        assert!(result.is_ok());

        let result = validate_resolved_ips(&private_ips, true);
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_resolved_ips_detects_dns_rebinding() {
        let malicious_ips: Vec<IpAddr> = vec![
            "127.0.0.1".parse().unwrap(),
            "93.184.216.34".parse().unwrap(),
        ];

        let result = validate_resolved_ips(&malicious_ips, false);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_resolved_ips_ipv6_mapped() {
        let ipv4_mapped_private: Vec<IpAddr> = vec!["::ffff:127.0.0.1".parse().unwrap()];
        let result = validate_resolved_ips(&ipv4_mapped_private, false);
        assert!(
            result.is_err(),
            "::ffff:127.0.0.1 (IPv4-mapped private) should be rejected"
        );

        let ipv4_mapped_public: Vec<IpAddr> = vec!["::ffff:8.8.8.8".parse().unwrap()];
        let result = validate_resolved_ips(&ipv4_mapped_public, false);
        assert!(
            result.is_ok(),
            "::ffff:8.8.8.8 (IPv4-mapped public) should be allowed"
        );
    }
}
