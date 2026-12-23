// Client simulation - per-profile ALPN offer

//! The ALPN protocol list a client profile offers, read from the ClientHello
//! captured for that client (`handshakebytes` in `data/client-simulation.txt`,
//! extension 16).
//!
//! Browsers offer `h2` and `http/1.1`; servers that pick the protocol from ALPN
//! (or refuse a handshake without a shared one) answer them differently from a
//! client that sends no ALPN, so the simulation offers the captured list and
//! reports what the server selects. Clients whose capture carries no ALPN
//! extension (Java, OpenSSL, mail clients, older Android) offer none.

use crate::data::client_data::ClientProfile;

const ALPN_EXTENSION: u16 = 0x0010;

/// ALPN protocols `profile` offers, in its preference order (empty when its
/// captured ClientHello has no ALPN extension or no capture exists).
pub(crate) fn profile_alpn_protocols(profile: &ClientProfile) -> Vec<Vec<u8>> {
    let Some(capture) = profile
        .handshake_bytes
        .as_deref()
        .filter(|capture| !capture.is_empty())
    else {
        return Vec::new();
    };
    match hex::decode(capture)
        .ok()
        .and_then(|bytes| alpn_from_client_hello(&bytes))
    {
        Some(protocols) => protocols,
        None => {
            tracing::warn!(event_name = "client_sim.alpn_capture_unparsed", client = %profile.short_id, "Client profile ClientHello capture could not be parsed; simulating without ALPN");
            Vec::new()
        }
    }
}

/// Minimal reader over TLS handshake bytes; every read is bounds-checked.
pub(super) struct Reader<'a> {
    pub(super) bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(super) fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.bytes.split_at_checked(len)?;
        self.bytes = rest;
        Some(head)
    }

    pub(super) fn u8(&mut self) -> Option<usize> {
        self.take(1).map(|bytes| usize::from(bytes[0]))
    }

    pub(super) fn u16(&mut self) -> Option<usize> {
        self.take(2)
            .map(|bytes| usize::from(u16::from_be_bytes([bytes[0], bytes[1]])))
    }

    pub(super) fn vec_u8(&mut self) -> Option<&'a [u8]> {
        let len = self.u8()?;
        self.take(len)
    }

    pub(super) fn vec_u16(&mut self) -> Option<&'a [u8]> {
        let len = self.u16()?;
        self.take(len)
    }
}

/// ALPN protocol names from a TLS ClientHello record; `Some(empty)` when the
/// hello has no ALPN extension, `None` when it is not a well-formed TLS
/// ClientHello record (e.g. an SSLv2-format hello).
fn alpn_from_client_hello(record: &[u8]) -> Option<Vec<Vec<u8>>> {
    match client_hello_extension(record, ALPN_EXTENSION)? {
        Some(body) => parse_protocol_name_list(body),
        None => Some(Vec::new()),
    }
}

/// Body of extension `extension_type` in a TLS ClientHello record:
/// `Some(None)` when the hello does not carry it, `None` when the record is
/// not a well-formed TLS ClientHello (e.g. an SSLv2-format hello).
pub(super) fn client_hello_extension(record: &[u8], extension_type: u16) -> Option<Option<&[u8]>> {
    let mut reader = Reader { bytes: record };
    // Record header: content type 22 (handshake), version, length.
    if reader.u8()? != 22 {
        return None;
    }
    reader.take(4)?;
    // Handshake header: type 1 (ClientHello), 24-bit length.
    if reader.u8()? != 1 {
        return None;
    }
    reader.take(3)?;
    // client_version, random, session_id, cipher_suites, compression_methods.
    reader.take(2 + 32)?;
    reader.vec_u8()?;
    reader.vec_u16()?;
    reader.vec_u8()?;
    if reader.bytes.is_empty() {
        return Some(None);
    }
    let mut extensions = Reader {
        bytes: reader.vec_u16()?,
    };
    while !extensions.bytes.is_empty() {
        let kind = extensions.u16()?;
        let body = extensions.vec_u16()?;
        if kind == usize::from(extension_type) {
            return Some(Some(body));
        }
    }
    Some(None)
}

pub(super) fn parse_protocol_name_list(body: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut list = Reader {
        bytes: Reader { bytes: body }.vec_u16()?,
    };
    let mut protocols = Vec::new();
    while !list.bytes.is_empty() {
        protocols.push(list.vec_u8()?.to_vec());
    }
    Some(protocols)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::client_data::client_db;

    fn client_hello(extensions: &[u8]) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]);
        body.push(0); // empty session id
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // one cipher suite
        body.extend_from_slice(&[0x01, 0x00]); // null compression
        body.extend_from_slice(extensions);
        let mut handshake = vec![0x01, 0x00];
        handshake.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        handshake.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&u16::try_from(handshake.len()).unwrap().to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    fn extensions(entries: &[(u16, &[u8])]) -> Vec<u8> {
        let mut block = Vec::new();
        for (extension_type, body) in entries {
            block.extend_from_slice(&extension_type.to_be_bytes());
            block.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
            block.extend_from_slice(body);
        }
        let mut out = u16::try_from(block.len()).unwrap().to_be_bytes().to_vec();
        out.extend_from_slice(&block);
        out
    }

    const H2_HTTP11: &[u8] = b"\x00\x0c\x02h2\x08http/1.1";

    #[test]
    fn parses_alpn_after_other_extensions() {
        let hello = client_hello(&extensions(&[
            (0x000a, b"\x00\x02\x00\x1d"),
            (16, H2_HTTP11),
        ]));
        assert_eq!(
            alpn_from_client_hello(&hello),
            Some(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
        );
    }

    #[test]
    fn hello_without_alpn_or_extensions_offers_none() {
        let hello = client_hello(&extensions(&[(0x000a, b"\x00\x02\x00\x1d")]));
        assert_eq!(alpn_from_client_hello(&hello), Some(Vec::new()));
        assert_eq!(alpn_from_client_hello(&client_hello(&[])), Some(Vec::new()));
    }

    #[test]
    fn malformed_hellos_are_rejected() {
        // SSLv2-format hello, a non-ClientHello handshake, truncation and a
        // protocol list whose length overruns the extension.
        assert_eq!(alpn_from_client_hello(&[0x80, 0x2e, 0x01]), None);
        let mut not_client_hello = client_hello(&[]);
        not_client_hello[5] = 2;
        assert_eq!(alpn_from_client_hello(&not_client_hello), None);
        assert_eq!(alpn_from_client_hello(&[0x16, 0x03]), None);
        let overrun = client_hello(&extensions(&[(16, b"\x00\x05\x02h2")]));
        assert_eq!(alpn_from_client_hello(&overrun), None);
        let truncated_extension = client_hello(&[0x00, 0x04, 0x00, 0x10, 0x00, 0x09]);
        assert_eq!(alpn_from_client_hello(&truncated_extension), None);
    }

    fn profile_with_capture(capture: Option<&str>) -> ClientProfile {
        let mut profile = client_db()
            .expect("client database")
            .current_clients()
            .into_iter()
            .next()
            .expect("a current client")
            .clone();
        profile.handshake_bytes = capture.map(str::to_string);
        profile
    }

    #[test]
    fn profile_without_valid_capture_offers_no_alpn() {
        assert!(profile_alpn_protocols(&profile_with_capture(None)).is_empty());
        assert!(profile_alpn_protocols(&profile_with_capture(Some(""))).is_empty());
        assert!(profile_alpn_protocols(&profile_with_capture(Some("zz"))).is_empty());
        assert!(profile_alpn_protocols(&profile_with_capture(Some("8001"))).is_empty());
    }

    fn current_profile_alpn(name_prefix: &str) -> Vec<String> {
        let db = client_db().expect("client database");
        let profile = db
            .current_clients()
            .into_iter()
            .find(|profile| profile.name.starts_with(name_prefix))
            .unwrap_or_else(|| panic!("no current profile named {name_prefix}"));
        profile_alpn_protocols(profile)
            .into_iter()
            .map(|protocol| String::from_utf8(protocol).expect("ASCII protocol"))
            .collect()
    }

    #[test]
    fn bundled_profiles_offer_their_captured_alpn() {
        let browser = ["h2", "http/1.1"];
        assert_eq!(current_profile_alpn("Chromium 137"), browser);
        assert_eq!(current_profile_alpn("Firefox 137"), browser);
        assert_eq!(current_profile_alpn("Safari 18.4 (macOS"), browser);
        assert_eq!(current_profile_alpn("Edge 133"), browser);
        assert_eq!(current_profile_alpn("Android 13/14"), ["http/1.1"]);
        assert_eq!(
            current_profile_alpn("IE 11 Win 8.1"),
            ["spdy/3", "http/1.1"]
        );
        assert!(current_profile_alpn("Java 21").is_empty());
        assert!(current_profile_alpn("OpenSSL 3.5").is_empty());
        assert!(current_profile_alpn("Thunderbird").is_empty());
    }

    #[test]
    fn every_current_profile_capture_parses() {
        let db = client_db().expect("client database");
        for profile in db.current_clients() {
            if let Some(capture) = profile.handshake_bytes.as_deref() {
                let bytes = hex::decode(capture).expect("hex capture");
                assert!(
                    alpn_from_client_hello(&bytes).is_some(),
                    "{} capture should parse",
                    profile.name
                );
            }
        }
    }
}
