// JARM probe builder - constructs the 10 TLS Client Hello packets for JARM fingerprinting
//
// JARM sends 10 different Client Hello probes with varying configurations:
// - Different TLS versions (1.1, 1.2, 1.3)
// - Different cipher orderings (FORWARD, REVERSE, TOP_HALF, BOTTOM_HALF, MIDDLE_OUT)
// - With/without GREASE
// - Different ALPN configurations
// - Different extension orders

use crate::Result;
use crate::utils::invalid_input_length::{u8_len, u16_len, u16_len_plus, u24_len};
use rand::RngExt;

/// JARM probe options
#[derive(Debug, Clone)]
pub struct JarmProbeOptions {
    pub hostname: String,
    pub port: u16,
    pub version: TlsVersion,
    pub cipher_list: CipherList,
    pub cipher_order: CipherOrder,
    pub grease: bool,
    pub alpn: AlpnMode,
    pub v13_mode: V13Mode,
    pub extension_order: ExtensionOrder,
}

/// JARM probe (built Client Hello packet)
#[derive(Debug, Clone)]
pub struct JarmProbe {
    pub options: JarmProbeOptions,
    packet: Vec<u8>,
}

impl JarmProbe {
    /// Build the probe packet
    pub fn build(&self) -> Vec<u8> {
        self.packet.clone()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsVersion {
    SSL30 = 0x0300,
    TLS10 = 0x0301,
    TLS11 = 0x0302,
    TLS12 = 0x0303,
    TLS13 = 0x0304,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherList {
    All,
    No13, // All ciphers except TLS 1.3
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherOrder {
    Forward,
    Reverse,
    TopHalf,
    BottomHalf,
    MiddleOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlpnMode {
    Alpn,     // Standard ALPN list
    RareAlpn, // Rare ALPN protocols (no h2/http1.1)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V13Mode {
    Support13,     // TLS 1.3 in supported_versions
    Support12Only, // Only up to TLS 1.2
    NoSupport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtensionOrder {
    Forward,
    Reverse,
}

/// Get the standard 10 JARM probes
pub fn get_probes(hostname: &str, port: u16) -> Result<Vec<JarmProbe>> {
    Ok(vec![
        // Probe 1: TLS 1.2, ALL ciphers, FORWARD order, NO_GREASE, ALPN, 1.2 support, REVERSE extensions
        build_probe(JarmProbeOptions {
            hostname: hostname.to_string(),
            port,
            version: TlsVersion::TLS12,
            cipher_list: CipherList::All,
            cipher_order: CipherOrder::Forward,
            grease: false,
            alpn: AlpnMode::Alpn,
            v13_mode: V13Mode::Support12Only,
            extension_order: ExtensionOrder::Reverse,
        })?,
        // Probe 2: TLS 1.2, ALL ciphers, REVERSE order, NO_GREASE, ALPN, 1.2 support, FORWARD extensions
        build_probe(JarmProbeOptions {
            hostname: hostname.to_string(),
            port,
            version: TlsVersion::TLS12,
            cipher_list: CipherList::All,
            cipher_order: CipherOrder::Reverse,
            grease: false,
            alpn: AlpnMode::Alpn,
            v13_mode: V13Mode::Support12Only,
            extension_order: ExtensionOrder::Forward,
        })?,
        // Probe 3: TLS 1.2, ALL ciphers, TOP_HALF order, NO_GREASE, ALPN, NO 1.3, FORWARD extensions
        build_probe(JarmProbeOptions {
            hostname: hostname.to_string(),
            port,
            version: TlsVersion::TLS12,
            cipher_list: CipherList::All,
            cipher_order: CipherOrder::TopHalf,
            grease: false,
            alpn: AlpnMode::Alpn,
            v13_mode: V13Mode::NoSupport,
            extension_order: ExtensionOrder::Forward,
        })?,
        // Probe 4: TLS 1.2, ALL ciphers, BOTTOM_HALF order, NO_GREASE, RARE_ALPN, NO 1.3, FORWARD extensions
        build_probe(JarmProbeOptions {
            hostname: hostname.to_string(),
            port,
            version: TlsVersion::TLS12,
            cipher_list: CipherList::All,
            cipher_order: CipherOrder::BottomHalf,
            grease: false,
            alpn: AlpnMode::RareAlpn,
            v13_mode: V13Mode::NoSupport,
            extension_order: ExtensionOrder::Forward,
        })?,
        // Probe 5: TLS 1.2, ALL ciphers, MIDDLE_OUT order, GREASE, RARE_ALPN, NO 1.3, REVERSE extensions
        build_probe(JarmProbeOptions {
            hostname: hostname.to_string(),
            port,
            version: TlsVersion::TLS12,
            cipher_list: CipherList::All,
            cipher_order: CipherOrder::MiddleOut,
            grease: true,
            alpn: AlpnMode::RareAlpn,
            v13_mode: V13Mode::NoSupport,
            extension_order: ExtensionOrder::Reverse,
        })?,
        // Probe 6: TLS 1.1, ALL ciphers, FORWARD order, NO_GREASE, ALPN, NO 1.3, FORWARD extensions
        build_probe(JarmProbeOptions {
            hostname: hostname.to_string(),
            port,
            version: TlsVersion::TLS11,
            cipher_list: CipherList::All,
            cipher_order: CipherOrder::Forward,
            grease: false,
            alpn: AlpnMode::Alpn,
            v13_mode: V13Mode::NoSupport,
            extension_order: ExtensionOrder::Forward,
        })?,
        // Probe 7: TLS 1.3, ALL ciphers, FORWARD order, NO_GREASE, ALPN, 1.3 support, REVERSE extensions
        build_probe(JarmProbeOptions {
            hostname: hostname.to_string(),
            port,
            version: TlsVersion::TLS13,
            cipher_list: CipherList::All,
            cipher_order: CipherOrder::Forward,
            grease: false,
            alpn: AlpnMode::Alpn,
            v13_mode: V13Mode::Support13,
            extension_order: ExtensionOrder::Reverse,
        })?,
        // Probe 8: TLS 1.3, ALL ciphers, REVERSE order, NO_GREASE, ALPN, 1.3 support, FORWARD extensions
        build_probe(JarmProbeOptions {
            hostname: hostname.to_string(),
            port,
            version: TlsVersion::TLS13,
            cipher_list: CipherList::All,
            cipher_order: CipherOrder::Reverse,
            grease: false,
            alpn: AlpnMode::Alpn,
            v13_mode: V13Mode::Support13,
            extension_order: ExtensionOrder::Forward,
        })?,
        // Probe 9: TLS 1.3, NO 1.3 ciphers, FORWARD order, NO_GREASE, ALPN, 1.3 support, FORWARD extensions
        build_probe(JarmProbeOptions {
            hostname: hostname.to_string(),
            port,
            version: TlsVersion::TLS13,
            cipher_list: CipherList::No13,
            cipher_order: CipherOrder::Forward,
            grease: false,
            alpn: AlpnMode::Alpn,
            v13_mode: V13Mode::Support13,
            extension_order: ExtensionOrder::Forward,
        })?,
        // Probe 10: TLS 1.3, ALL ciphers, MIDDLE_OUT order, GREASE, ALPN, 1.3 support, REVERSE extensions
        build_probe(JarmProbeOptions {
            hostname: hostname.to_string(),
            port,
            version: TlsVersion::TLS13,
            cipher_list: CipherList::All,
            cipher_order: CipherOrder::MiddleOut,
            grease: true,
            alpn: AlpnMode::Alpn,
            v13_mode: V13Mode::Support13,
            extension_order: ExtensionOrder::Reverse,
        })?,
    ])
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests_extra {
    use super::*;

    #[test]
    fn test_get_probes_configuration_basics() {
        let probes = get_probes("example.com", 443).expect("JARM probes should build");
        assert_eq!(probes.len(), 10);

        let first = &probes[0].options;
        assert_eq!(first.hostname, "example.com");
        assert_eq!(first.port, 443);
        assert_eq!(first.version, TlsVersion::TLS12);
        assert_eq!(first.cipher_order, CipherOrder::Forward);
        assert_eq!(first.alpn, AlpnMode::Alpn);
        assert_eq!(first.v13_mode, V13Mode::Support12Only);
    }

    /// The probe queue of the Salesforce reference implementation (jarm.py
    /// `main`): every probe offers ALPN, the standard list or the rare one.
    #[test]
    fn probes_match_the_reference_queue() {
        use AlpnMode::{Alpn, RareAlpn};
        use CipherOrder::{BottomHalf, Forward, MiddleOut, Reverse, TopHalf};
        let reference = [
            (
                TlsVersion::TLS12,
                CipherList::All,
                Forward,
                false,
                Alpn,
                V13Mode::Support12Only,
                ExtensionOrder::Reverse,
            ),
            (
                TlsVersion::TLS12,
                CipherList::All,
                Reverse,
                false,
                Alpn,
                V13Mode::Support12Only,
                ExtensionOrder::Forward,
            ),
            (
                TlsVersion::TLS12,
                CipherList::All,
                TopHalf,
                false,
                Alpn,
                V13Mode::NoSupport,
                ExtensionOrder::Forward,
            ),
            (
                TlsVersion::TLS12,
                CipherList::All,
                BottomHalf,
                false,
                RareAlpn,
                V13Mode::NoSupport,
                ExtensionOrder::Forward,
            ),
            (
                TlsVersion::TLS12,
                CipherList::All,
                MiddleOut,
                true,
                RareAlpn,
                V13Mode::NoSupport,
                ExtensionOrder::Reverse,
            ),
            (
                TlsVersion::TLS11,
                CipherList::All,
                Forward,
                false,
                Alpn,
                V13Mode::NoSupport,
                ExtensionOrder::Forward,
            ),
            (
                TlsVersion::TLS13,
                CipherList::All,
                Forward,
                false,
                Alpn,
                V13Mode::Support13,
                ExtensionOrder::Reverse,
            ),
            (
                TlsVersion::TLS13,
                CipherList::All,
                Reverse,
                false,
                Alpn,
                V13Mode::Support13,
                ExtensionOrder::Forward,
            ),
            (
                TlsVersion::TLS13,
                CipherList::No13,
                Forward,
                false,
                Alpn,
                V13Mode::Support13,
                ExtensionOrder::Forward,
            ),
            (
                TlsVersion::TLS13,
                CipherList::All,
                MiddleOut,
                true,
                Alpn,
                V13Mode::Support13,
                ExtensionOrder::Reverse,
            ),
        ];
        let probes = get_probes("example.com", 443).expect("JARM probes should build");
        for (index, (probe, expected)) in probes.iter().zip(reference).enumerate() {
            let options = &probe.options;
            let actual = (
                options.version,
                options.cipher_list,
                options.cipher_order,
                options.grease,
                options.alpn,
                options.v13_mode,
                options.extension_order,
            );
            assert_eq!(actual, expected, "probe {}", index + 1);
        }
    }
}

/// Build a single JARM probe
fn build_probe(options: JarmProbeOptions) -> Result<JarmProbe> {
    let packet = build_client_hello(&options)?;
    Ok(JarmProbe { options, packet })
}

/// Build TLS Client Hello packet
fn build_client_hello(opts: &JarmProbeOptions) -> Result<Vec<u8>> {
    let mut payload = vec![0x16]; // Handshake content type
    let mut hello = Vec::new();

    // Record and handshake version
    match opts.version {
        TlsVersion::SSL30 => {
            payload.extend_from_slice(&[0x03, 0x00]);
            hello.extend_from_slice(&[0x03, 0x00]);
        }
        TlsVersion::TLS10 => {
            payload.extend_from_slice(&[0x03, 0x01]);
            hello.extend_from_slice(&[0x03, 0x01]);
        }
        TlsVersion::TLS11 => {
            payload.extend_from_slice(&[0x03, 0x02]);
            hello.extend_from_slice(&[0x03, 0x02]);
        }
        TlsVersion::TLS12 => {
            payload.extend_from_slice(&[0x03, 0x03]);
            hello.extend_from_slice(&[0x03, 0x03]);
        }
        TlsVersion::TLS13 => {
            payload.extend_from_slice(&[0x03, 0x01]); // Record version is 0x0301 for TLS 1.3
            hello.extend_from_slice(&[0x03, 0x03]); // ClientHello version is 0x0303
        }
    }

    // Random (32 bytes)
    let random = random_bytes(32);
    hello.extend_from_slice(&random);

    // Session ID
    let session_id = random_bytes(32);
    hello.push(u8_len(session_id.len(), "session ID")?);
    hello.extend_from_slice(&session_id);

    // Cipher suites
    let ciphers = get_ciphers(opts);
    hello.extend_from_slice(&u16_to_bytes(u16_len(ciphers.len(), "cipher suites")?));
    hello.extend_from_slice(&ciphers);

    // Compression methods (1 = NULL)
    hello.extend_from_slice(&[0x01, 0x00]);

    // Extensions
    let extensions = get_extensions(opts)?;
    hello.extend_from_slice(&extensions);

    // Build handshake protocol
    let mut handshake = vec![0x01]; // ClientHello type
    handshake.extend_from_slice(&u24_len(hello.len(), "ClientHello handshake")?);
    handshake.extend_from_slice(&hello);

    // Add length to payload
    payload.extend_from_slice(&u16_to_bytes(u16_len(handshake.len(), "TLS record")?));
    payload.extend_from_slice(&handshake);

    Ok(payload)
}

/// Full JARM cipher list including TLS 1.3 suites.
/// The No13 variant is derived by filtering out 0x13xx entries.
const JARM_ALL_CIPHERS: &[[u8; 2]] = &[
    [0x00, 0x16],
    [0x00, 0x33],
    [0x00, 0x67],
    [0xc0, 0x9e],
    [0xc0, 0xa2],
    [0x00, 0x9e],
    [0x00, 0x39],
    [0x00, 0x6b],
    [0xc0, 0x9f],
    [0xc0, 0xa3],
    [0x00, 0x9f],
    [0x00, 0x45],
    [0x00, 0xbe],
    [0x00, 0x88],
    [0x00, 0xc4],
    [0x00, 0x9a],
    [0xc0, 0x08],
    [0xc0, 0x09],
    [0xc0, 0x23],
    [0xc0, 0xac],
    [0xc0, 0xae],
    [0xc0, 0x2b],
    [0xc0, 0x0a],
    [0xc0, 0x24],
    [0xc0, 0xad],
    [0xc0, 0xaf],
    [0xc0, 0x2c],
    [0xc0, 0x72],
    [0xc0, 0x73],
    [0xcc, 0xa9],
    [0x13, 0x02],
    [0x13, 0x01],
    [0xcc, 0x14],
    [0xc0, 0x07],
    [0xc0, 0x12],
    [0xc0, 0x13],
    [0xc0, 0x27],
    [0xc0, 0x2f],
    [0xc0, 0x14],
    [0xc0, 0x28],
    [0xc0, 0x30],
    [0xc0, 0x60],
    [0xc0, 0x61],
    [0xc0, 0x76],
    [0xc0, 0x77],
    [0xcc, 0xa8],
    [0x13, 0x05],
    [0x13, 0x04],
    [0x13, 0x03],
    [0xcc, 0x13],
    [0xc0, 0x11],
    [0x00, 0x0a],
    [0x00, 0x2f],
    [0x00, 0x3c],
    [0xc0, 0x9c],
    [0xc0, 0xa0],
    [0x00, 0x9c],
    [0x00, 0x35],
    [0x00, 0x3d],
    [0xc0, 0x9d],
    [0xc0, 0xa1],
    [0x00, 0x9d],
    [0x00, 0x41],
    [0x00, 0xba],
    [0x00, 0x84],
    [0x00, 0xc0],
    [0x00, 0x07],
    [0x00, 0x04],
    [0x00, 0x05],
];

/// Get cipher suites based on options
fn get_ciphers(opts: &JarmProbeOptions) -> Vec<u8> {
    let mut ciphers: Vec<[u8; 2]> = match opts.cipher_list {
        CipherList::All => JARM_ALL_CIPHERS.to_vec(),
        CipherList::No13 => JARM_ALL_CIPHERS
            .iter()
            .copied()
            .filter(|c| c[0] != 0x13)
            .collect(),
    };

    // Reorder ciphers
    ciphers = reorder_ciphers(ciphers, opts.cipher_order);

    // Add GREASE if requested
    if opts.grease {
        ciphers.insert(0, random_grease());
    }

    // Flatten to bytes
    ciphers.iter().flat_map(|c| c.iter().copied()).collect()
}

/// Reorder cipher list
fn reorder_ciphers(mut ciphers: Vec<[u8; 2]>, order: CipherOrder) -> Vec<[u8; 2]> {
    match order {
        CipherOrder::Forward => ciphers,
        CipherOrder::Reverse => {
            ciphers.reverse();
            ciphers
        }
        CipherOrder::TopHalf => {
            // Canonical JARM: the middle element first (odd lengths only), then the
            // first half reversed. Equivalent to bottom_half(reverse(ciphers)) with
            // the center prepended when the count is odd.
            let len = ciphers.len();
            let middle = len / 2;
            let mut result = Vec::with_capacity(len.div_ceil(2));
            if len % 2 == 1
                && let Some(cipher) = ciphers.get(middle).copied()
            {
                result.push(cipher);
            }
            for cipher in ciphers.get(..middle).unwrap_or_default().iter().rev() {
                result.push(*cipher);
            }
            result
        }
        CipherOrder::BottomHalf => {
            let len = ciphers.len();
            if len % 2 == 1 {
                ciphers.get((len / 2) + 1..).unwrap_or_default().to_vec()
            } else {
                ciphers.get(len / 2..).unwrap_or_default().to_vec()
            }
        }
        CipherOrder::MiddleOut => {
            let len = ciphers.len();
            let middle = len / 2;
            let mut result = Vec::new();

            if len % 2 == 1 {
                result.push(ciphers[middle]);
                for i in 1..=middle {
                    result.push(ciphers[middle + i]);
                    result.push(ciphers[middle - i]);
                }
            } else {
                // Canonical JARM: interleave outward from the center, taking the
                // right-of-center element before the left-of-center one each step.
                for i in 1..=middle {
                    result.push(ciphers[middle - 1 + i]);
                    result.push(ciphers[middle - i]);
                }
            }

            result
        }
    }
}

/// Get extensions
fn get_extensions(opts: &JarmProbeOptions) -> Result<Vec<u8>> {
    let mut all_extensions = Vec::new();

    // GREASE extension
    if opts.grease {
        all_extensions.extend_from_slice(&random_grease());
        all_extensions.extend_from_slice(&[0x00, 0x00]);
    }

    // Server Name Indication (SNI)
    all_extensions.extend_from_slice(&ext_server_name(&opts.hostname)?);

    // Extended Master Secret
    all_extensions.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);

    // SessionTicket TLS
    all_extensions.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x01]);

    // Renegotiation Info
    all_extensions.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]);

    // Supported Groups
    all_extensions.extend_from_slice(&[
        0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19,
    ]);

    // EC Point Formats
    all_extensions.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);

    // Session Ticket
    all_extensions.extend_from_slice(&[0x00, 0x23, 0x00, 0x00]);

    // ALPN
    all_extensions.extend_from_slice(&ext_alpn(opts)?);

    // Signature Algorithms
    all_extensions.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x14, 0x00, 0x12, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08,
        0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01, 0x02, 0x01,
    ]);

    // Key Share
    all_extensions.extend_from_slice(&ext_key_share(opts.grease)?);

    // PSK Key Exchange Modes
    all_extensions.extend_from_slice(&[0x00, 0x2d, 0x00, 0x02, 0x01, 0x01]);

    // Supported Versions
    if opts.version == TlsVersion::TLS13 || opts.v13_mode == V13Mode::Support12Only {
        all_extensions.extend_from_slice(&ext_supported_versions(opts)?);
    }

    // Wrap extensions with length
    let mut result = u16_to_bytes(u16_len(all_extensions.len(), "extensions")?).to_vec();
    result.extend_from_slice(&all_extensions);

    Ok(result)
}

/// Server Name Indication extension
fn ext_server_name(name: &str) -> Result<Vec<u8>> {
    let mut ext = vec![0x00, 0x00]; // Extension type

    let mut list = Vec::new();
    list.push(0x00); // Name type: hostname
    list.extend_from_slice(&u16_to_bytes(u16_len(name.len(), "SNI hostname")?));
    list.extend_from_slice(name.as_bytes());

    let mut data = Vec::new();
    data.extend_from_slice(&u16_to_bytes(u16_len(list.len(), "SNI server name list")?));
    data.extend_from_slice(&list);

    ext.extend_from_slice(&u16_to_bytes(u16_len(data.len(), "SNI extension")?));
    ext.extend_from_slice(&data);

    Ok(ext)
}

/// ALPN extension
fn ext_alpn(opts: &JarmProbeOptions) -> Result<Vec<u8>> {
    let mut ext = vec![0x00, 0x10]; // Extension type

    let alpn_list: Vec<&[u8]> = match opts.alpn {
        AlpnMode::RareAlpn => vec![
            b"\x08http/0.9",
            b"\x08http/1.0",
            b"\x06spdy/1",
            b"\x06spdy/2",
            b"\x06spdy/3",
            b"\x03h2c",
            b"\x02hq",
        ],
        AlpnMode::Alpn => vec![
            b"\x08http/0.9",
            b"\x08http/1.0",
            b"\x08http/1.1",
            b"\x06spdy/1",
            b"\x06spdy/2",
            b"\x06spdy/3",
            b"\x02h2",
            b"\x03h2c",
            b"\x02hq",
        ],
    };

    // Reorder ALPN if requested
    let mut ordered_list = alpn_list;
    if opts.extension_order == ExtensionOrder::Reverse {
        ordered_list.reverse();
    }

    let mut all_alpn = Vec::new();
    for alpn in ordered_list {
        all_alpn.extend_from_slice(alpn);
    }

    ext.extend_from_slice(&u16_to_bytes(u16_len_plus(
        all_alpn.len(),
        2,
        "ALPN extension",
    )?));
    ext.extend_from_slice(&u16_to_bytes(u16_len(all_alpn.len(), "ALPN list")?));
    ext.extend_from_slice(&all_alpn);

    Ok(ext)
}

/// Key Share extension
fn ext_key_share(grease: bool) -> Result<Vec<u8>> {
    let mut ext = vec![0x00, 0x33]; // Extension type
    let mut share_ext = Vec::new();

    if grease {
        share_ext.extend_from_slice(&random_grease());
        share_ext.extend_from_slice(&[0x00, 0x01, 0x00]);
    }

    // x25519 key share
    share_ext.extend_from_slice(&[0x00, 0x1d]); // Group: x25519
    share_ext.extend_from_slice(&[0x00, 0x20]); // Length: 32
    share_ext.extend_from_slice(&random_bytes(32));

    let first_length = share_ext.len() + 2;
    let second_length = share_ext.len();

    ext.extend_from_slice(&u16_to_bytes(u16_len(first_length, "key share extension")?));
    ext.extend_from_slice(&u16_to_bytes(u16_len(second_length, "key share entries")?));
    ext.extend_from_slice(&share_ext);

    Ok(ext)
}

/// Supported Versions extension
fn ext_supported_versions(opts: &JarmProbeOptions) -> Result<Vec<u8>> {
    let mut ext = vec![0x00, 0x2b]; // Extension type

    let mut versions: Vec<[u8; 2]> = match opts.v13_mode {
        V13Mode::Support12Only => vec![[0x03, 0x01], [0x03, 0x02], [0x03, 0x03]],
        V13Mode::Support13 => vec![[0x03, 0x01], [0x03, 0x02], [0x03, 0x03], [0x03, 0x04]],
        V13Mode::NoSupport => vec![[0x03, 0x01], [0x03, 0x02], [0x03, 0x03]],
    };

    if opts.extension_order == ExtensionOrder::Reverse {
        versions.reverse();
    }

    let mut ver = Vec::new();
    if opts.grease {
        ver.extend_from_slice(&random_grease());
    }

    for v in versions {
        ver.extend_from_slice(&v);
    }

    ext.extend_from_slice(&u16_to_bytes(u16_len_plus(
        ver.len(),
        1,
        "supported versions extension",
    )?));
    ext.push(u8_len(ver.len(), "supported versions list")?);
    ext.extend_from_slice(&ver);

    Ok(ext)
}

/// Generate random bytes
fn random_bytes(len: usize) -> Vec<u8> {
    use rand::Rng;
    let mut rng = rand::rng();
    let mut bytes = vec![0u8; len];
    rng.fill_bytes(&mut bytes);
    bytes
}

/// Generate random GREASE value
fn random_grease() -> [u8; 2] {
    let mut rng = rand::rng();
    let val = rng.random_range(0..16);
    let byte = 0x0a + (val << 4);
    [byte, byte]
}

/// Convert u16 to big-endian bytes
fn u16_to_bytes(val: u16) -> [u8; 2] {
    val.to_be_bytes()
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_probes() {
        let probes = get_probes("example.com", 443).expect("JARM probes should build");
        assert_eq!(probes.len(), 10);

        // Verify probe 1
        assert_eq!(probes[0].options.version, TlsVersion::TLS12);
        assert_eq!(probes[0].options.cipher_order, CipherOrder::Forward);
        assert!(!probes[0].options.grease);

        // Verify probe 10
        assert_eq!(probes[9].options.version, TlsVersion::TLS13);
        assert_eq!(probes[9].options.cipher_order, CipherOrder::MiddleOut);
        assert!(probes[9].options.grease);
    }

    #[test]
    fn test_cipher_reordering() {
        let ciphers = vec![[0x01, 0x02], [0x03, 0x04], [0x05, 0x06], [0x07, 0x08]];

        // Forward
        let forward = reorder_ciphers(ciphers.clone(), CipherOrder::Forward);
        assert_eq!(forward, ciphers);

        // Reverse
        let reverse = reorder_ciphers(ciphers.clone(), CipherOrder::Reverse);
        assert_eq!(
            reverse,
            vec![[0x07, 0x08], [0x05, 0x06], [0x03, 0x04], [0x01, 0x02]]
        );

        // Middle Out (even length): interleave outward from center, right-of-center first.
        let middle_out = reorder_ciphers(ciphers.clone(), CipherOrder::MiddleOut);
        assert_eq!(
            middle_out,
            vec![[0x05, 0x06], [0x03, 0x04], [0x07, 0x08], [0x01, 0x02]]
        );

        // Top Half (even length): first half reversed.
        let top_half = reorder_ciphers(ciphers.clone(), CipherOrder::TopHalf);
        assert_eq!(top_half, vec![[0x03, 0x04], [0x01, 0x02]]);

        // Bottom Half (even length): second half in order.
        let bottom_half = reorder_ciphers(ciphers.clone(), CipherOrder::BottomHalf);
        assert_eq!(bottom_half, vec![[0x05, 0x06], [0x07, 0x08]]);

        assert!(reorder_ciphers(Vec::new(), CipherOrder::MiddleOut).is_empty());
    }

    #[test]
    fn test_cipher_reordering_odd_length_matches_canonical_jarm() {
        let ciphers = vec![[0x01, 0x02], [0x03, 0x04], [0x05, 0x06]];

        // Top Half (odd length): center element, then first half reversed.
        let top_half = reorder_ciphers(ciphers.clone(), CipherOrder::TopHalf);
        assert_eq!(top_half, vec![[0x03, 0x04], [0x01, 0x02]]);

        // Bottom Half (odd length): elements after the center.
        let bottom_half = reorder_ciphers(ciphers.clone(), CipherOrder::BottomHalf);
        assert_eq!(bottom_half, vec![[0x05, 0x06]]);

        // Middle Out (odd length): center first, then interleave outward.
        let middle_out = reorder_ciphers(ciphers.clone(), CipherOrder::MiddleOut);
        assert_eq!(middle_out, vec![[0x03, 0x04], [0x05, 0x06], [0x01, 0x02]]);
    }

    #[test]
    fn test_client_hello_structure() {
        let mut opts = JarmProbeOptions {
            hostname: "example.com".to_string(),
            port: 443,
            version: TlsVersion::TLS12,
            cipher_list: CipherList::All,
            cipher_order: CipherOrder::Forward,
            grease: false,
            alpn: AlpnMode::Alpn,
            v13_mode: V13Mode::Support12Only,
            extension_order: ExtensionOrder::Forward,
        };

        let packet = build_client_hello(&opts).expect("ClientHello should build");

        // Should start with handshake content type (0x16)
        assert_eq!(packet[0], 0x16);

        // Version should be 0x0303 for TLS 1.2
        assert_eq!(packet[1], 0x03);
        assert_eq!(packet[2], 0x03);

        // Should have reasonable length (> 100 bytes)
        assert!(packet.len() > 100);

        opts.v13_mode = V13Mode::NoSupport;
        let versions = ext_supported_versions(&opts).expect("supported versions should build");
        assert!(versions.windows(2).any(|version| version == [0x03, 0x03]));
        assert!(!versions.windows(2).any(|version| version == [0x03, 0x04]));
    }

    #[test]
    fn test_client_hello_uses_requested_legacy_protocol_versions() {
        for (version, wire_version) in [
            (TlsVersion::SSL30, [0x03, 0x00]),
            (TlsVersion::TLS10, [0x03, 0x01]),
        ] {
            let opts = JarmProbeOptions {
                hostname: "example.com".to_string(),
                port: 443,
                version,
                cipher_list: CipherList::All,
                cipher_order: CipherOrder::Forward,
                grease: false,
                alpn: AlpnMode::Alpn,
                v13_mode: V13Mode::NoSupport,
                extension_order: ExtensionOrder::Forward,
            };

            let packet = build_client_hello(&opts).expect("legacy ClientHello should build");

            assert_eq!(&packet[1..3], &wire_version);
            assert_eq!(&packet[9..11], &wire_version);
        }
    }

    #[test]
    fn test_client_hello_rejects_sni_exceeding_tls_length_limit() {
        let opts = JarmProbeOptions {
            hostname: "a".repeat(usize::from(u16::MAX) + 1),
            port: 443,
            version: TlsVersion::TLS12,
            cipher_list: CipherList::All,
            cipher_order: CipherOrder::Forward,
            grease: false,
            alpn: AlpnMode::Alpn,
            v13_mode: V13Mode::NoSupport,
            extension_order: ExtensionOrder::Forward,
        };

        assert!(build_client_hello(&opts).is_err());
    }
}
