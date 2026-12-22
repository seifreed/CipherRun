//! Decoding of an `ECHConfigList` (RFC 9849 §4) into the fields a report
//! shows: config ID, HPKE KEM, KDF/AEAD pairs and the public name.

use serde::{Deserialize, Serialize};

/// The ECHConfig version RFC 9849 defines (`0xfe0d`). Other versions are
/// listed with their version only.
pub const ECH_CONFIG_VERSION: u16 = 0xfe0d;

/// One HPKE symmetric cipher suite an ECH configuration accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EchCipherSuite {
    /// HPKE KDF identifier (RFC 9180 §7.2; 1 = HKDF-SHA256)
    pub kdf_id: u16,
    /// HPKE AEAD identifier (RFC 9180 §7.3; 1 = AES-128-GCM, 3 = ChaCha20Poly1305)
    pub aead_id: u16,
}

/// One entry of an `ECHConfigList`. For a version other than `0xfe0d` only
/// `version` is filled in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EchConfigInfo {
    pub version: u16,
    #[serde(default)]
    pub config_id: Option<u8>,
    /// HPKE KEM identifier (RFC 9180 §7.1; 0x0020 = DHKEM(X25519, HKDF-SHA256))
    #[serde(default)]
    pub kem_id: Option<u16>,
    #[serde(default)]
    pub cipher_suites: Vec<EchCipherSuite>,
    #[serde(default)]
    pub maximum_name_length: Option<u8>,
    /// Name the outer ClientHello carries in SNI; non-printable bytes are
    /// replaced by `?`.
    #[serde(default)]
    pub public_name: Option<String>,
}

impl EchConfigInfo {
    /// One-line description: `id 111, KEM X25519, HKDF-SHA256/AES-128-GCM,
    /// public name cloudflare-ech.com`.
    pub fn summary(&self) -> String {
        let (Some(config_id), Some(kem_id)) = (self.config_id, self.kem_id) else {
            return format!("version 0x{:04x} (not decoded)", self.version);
        };
        let suites: Vec<String> = self
            .cipher_suites
            .iter()
            .map(|suite| format!("{}/{}", kdf_name(suite.kdf_id), aead_name(suite.aead_id)))
            .collect();
        format!(
            "id {config_id}, KEM {}, {}, public name {}",
            kem_name(kem_id),
            suites.join(" "),
            self.public_name.as_deref().unwrap_or("?")
        )
    }
}

fn kem_name(id: u16) -> String {
    match id {
        0x0010 => "P-256".to_string(),
        0x0011 => "P-384".to_string(),
        0x0012 => "P-521".to_string(),
        0x0020 => "X25519".to_string(),
        0x0021 => "X448".to_string(),
        other => format!("0x{other:04x}"),
    }
}

fn kdf_name(id: u16) -> String {
    match id {
        1 => "HKDF-SHA256".to_string(),
        2 => "HKDF-SHA384".to_string(),
        3 => "HKDF-SHA512".to_string(),
        other => format!("KDF 0x{other:04x}"),
    }
}

fn aead_name(id: u16) -> String {
    match id {
        1 => "AES-128-GCM".to_string(),
        2 => "AES-256-GCM".to_string(),
        3 => "ChaCha20Poly1305".to_string(),
        other => format!("AEAD 0x{other:04x}"),
    }
}

struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        if self.data.len() < len {
            return None;
        }
        let (head, tail) = self.data.split_at(len);
        self.data = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|bytes| bytes[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn vec16(&mut self) -> Option<&'a [u8]> {
        let len = self.u16()?;
        self.take(usize::from(len))
    }
}

/// Decode an `ECHConfigList`; `None` when it is malformed.
pub fn parse_config_list(list: &[u8]) -> Option<Vec<EchConfigInfo>> {
    let mut outer = Reader { data: list };
    let mut entries = Reader {
        data: outer.vec16()?,
    };
    if !outer.data.is_empty() {
        return None;
    }
    let mut configs = Vec::new();
    while !entries.data.is_empty() {
        let version = entries.u16()?;
        let contents = entries.vec16()?;
        configs.push(if version == ECH_CONFIG_VERSION {
            parse_contents(contents)?
        } else {
            EchConfigInfo {
                version,
                config_id: None,
                kem_id: None,
                cipher_suites: Vec::new(),
                maximum_name_length: None,
                public_name: None,
            }
        });
    }
    Some(configs)
}

fn parse_contents(contents: &[u8]) -> Option<EchConfigInfo> {
    let mut reader = Reader { data: contents };
    let config_id = reader.u8()?;
    let kem_id = reader.u16()?;
    reader.vec16()?; // HPKE public key
    let mut suites = Reader {
        data: reader.vec16()?,
    };
    let mut cipher_suites = Vec::new();
    while !suites.data.is_empty() {
        let kdf_id = suites.u16()?;
        let aead_id = suites.u16()?;
        cipher_suites.push(EchCipherSuite { kdf_id, aead_id });
    }
    let maximum_name_length = reader.u8()?;
    let name_len = reader.u8()?;
    let public_name = reader.take(usize::from(name_len))?;
    reader.vec16()?; // extensions
    if !reader.data.is_empty() {
        return None;
    }
    Some(EchConfigInfo {
        version: ECH_CONFIG_VERSION,
        config_id: Some(config_id),
        kem_id: Some(kem_id),
        cipher_suites,
        maximum_name_length: Some(maximum_name_length),
        public_name: Some(printable(public_name)),
    })
}

fn printable(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&byte| {
            if byte.is_ascii_graphic() {
                char::from(byte)
            } else {
                '?'
            }
        })
        .collect()
}

/// Encode one `0xfe0d` ECHConfig into an `ECHConfigList` (test fixtures).
#[cfg(test)]
pub(crate) fn config_list(config_id: u8, public_name: &str) -> Vec<u8> {
    let mut config = vec![config_id, 0, 0x20, 0, 0x20];
    config.extend([0x42; 32]);
    config.extend([0, 4, 0, 1, 0, 1, 0]);
    config.push(u8::try_from(public_name.len()).expect("short public name"));
    config.extend(public_name.as_bytes());
    config.extend([0, 0]);
    let config_len = u16::try_from(config.len()).expect("short config");
    let mut list = (config_len + 4).to_be_bytes().to_vec();
    list.extend(ECH_CONFIG_VERSION.to_be_bytes());
    list.extend(config_len.to_be_bytes());
    list.extend(config);
    list
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_published_config_decodes_to_its_report_fields() {
        let configs = parse_config_list(&config_list(7, "public.example")).expect("valid list");
        assert_eq!(
            configs,
            vec![EchConfigInfo {
                version: ECH_CONFIG_VERSION,
                config_id: Some(7),
                kem_id: Some(0x20),
                cipher_suites: vec![EchCipherSuite {
                    kdf_id: 1,
                    aead_id: 1
                }],
                maximum_name_length: Some(0),
                public_name: Some("public.example".to_string()),
            }]
        );
    }

    #[test]
    fn unknown_versions_are_listed_by_version_only() {
        let mut list = config_list(1, "a.example");
        // Append an unknown-version entry and fix the list length.
        list.extend([0xfe, 0x0a, 0, 2, 9, 9]);
        let total = u16::try_from(list.len() - 2).unwrap();
        list[..2].copy_from_slice(&total.to_be_bytes());

        let configs = parse_config_list(&list).expect("valid list");
        assert_eq!(configs.len(), 2);
        assert_eq!(configs[1].version, 0xfe0a);
        assert_eq!(configs[1].public_name, None);
        assert!(configs[1].cipher_suites.is_empty());
    }

    #[test]
    fn malformed_lists_are_rejected() {
        let valid = config_list(1, "a.example");
        assert_eq!(parse_config_list(&[]), None);
        assert_eq!(parse_config_list(&valid[..valid.len() - 1]), None);
        let mut trailing = valid.clone();
        trailing.push(0);
        assert_eq!(parse_config_list(&trailing), None);
        // A config whose contents end inside the cipher-suite list.
        assert_eq!(
            parse_config_list(&[0, 13, 0xfe, 0x0d, 0, 9, 1, 0, 0x20, 0, 1, 0x42, 0, 2, 0]),
            None
        );
        // Contents with bytes after the extensions.
        let mut padded = valid.clone();
        padded.push(0);
        let config_len = u16::from_be_bytes([padded[4], padded[5]]) + 1;
        padded[4..6].copy_from_slice(&config_len.to_be_bytes());
        let total = u16::try_from(padded.len() - 2).unwrap();
        padded[..2].copy_from_slice(&total.to_be_bytes());
        assert_eq!(parse_config_list(&padded), None);
        // A truncated contents: config ID only.
        assert_eq!(parse_config_list(&[0, 5, 0xfe, 0x0d, 0, 1, 1]), None);
    }

    #[test]
    fn summaries_name_known_algorithms() {
        let configs = parse_config_list(&config_list(111, "cloudflare-ech.com")).unwrap();
        assert_eq!(
            configs[0].summary(),
            "id 111, KEM X25519, HKDF-SHA256/AES-128-GCM, public name cloudflare-ech.com"
        );
        let mut other = configs[0].clone();
        other.public_name = None;
        other.cipher_suites = (1..=4)
            .map(|id| EchCipherSuite {
                kdf_id: id,
                aead_id: id,
            })
            .collect();
        let names: Vec<String> = [0x10, 0x11, 0x12, 0x21, 0x99]
            .into_iter()
            .map(|kem| {
                other.kem_id = Some(kem);
                other.summary()
            })
            .collect();
        assert!(names[0].contains("KEM P-256"));
        assert!(names[1].contains("KEM P-384"));
        assert!(names[2].contains("KEM P-521"));
        assert!(names[3].contains("KEM X448"));
        assert!(names[4].contains("KEM 0x0099"));
        assert!(names[4].contains(
            "HKDF-SHA256/AES-128-GCM HKDF-SHA384/AES-256-GCM HKDF-SHA512/ChaCha20Poly1305 KDF 0x0004/AEAD 0x0004"
        ));
        assert!(names[4].ends_with("public name ?"));
        let opaque = EchConfigInfo {
            version: 0xfe0a,
            config_id: None,
            kem_id: None,
            cipher_suites: Vec::new(),
            maximum_name_length: None,
            public_name: None,
        };
        assert_eq!(opaque.summary(), "version 0xfe0a (not decoded)");
    }

    #[test]
    fn control_bytes_in_the_public_name_are_masked() {
        let configs = parse_config_list(&config_list(1, "evil\u{1b}[31m")).expect("valid list");
        assert_eq!(configs[0].public_name.as_deref(), Some("evil?[31m"));
    }
}
