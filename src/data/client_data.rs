// Client Simulation Data Parser - Parses client-simulation.txt

use crate::{Result, TlsError};
use std::collections::HashMap;
use std::sync::Arc;

/// Version of the machine-readable compatibility-profile contract.
pub const CLIENT_COMPATIBILITY_PROFILE_SCHEMA_VERSION: &str = "1.0";

/// Get the global client database
///
/// Returns the database if already initialized, or initializes it on first call.
/// Returns an error if the embedded database is malformed.
pub fn client_db() -> Result<Arc<ClientDatabase>> {
    client_db_from(&CLIENT_DB)
}

fn client_db_from(
    database: &std::result::Result<Arc<ClientDatabase>, String>,
) -> Result<Arc<ClientDatabase>> {
    database
        .as_ref()
        .map(Arc::clone)
        .map_err(|e| TlsError::Other(e.clone()))
}

/// Cached embedded client database.
pub static CLIENT_DB: std::sync::LazyLock<std::result::Result<Arc<ClientDatabase>, String>> =
    std::sync::LazyLock::new(|| cache_client_database(ClientDatabase::load()));

fn cache_client_database(
    database: Result<ClientDatabase>,
) -> std::result::Result<Arc<ClientDatabase>, String> {
    database
        .map(Arc::new)
        .map_err(|e| format!("Failed to load embedded client database: {e}"))
}

/// Client handshake profile
#[derive(Debug, Clone)]
pub struct ClientProfile {
    /// Human-readable name
    pub name: String,
    /// Short identifier
    pub short_id: String,
    /// OpenSSL cipher string
    pub cipher_string: Option<String>,
    /// TLS 1.3 ciphersuites
    pub tls13_ciphers: Option<String>,
    /// SNI usage
    pub uses_sni: bool,
    /// Warning message
    pub warning: Option<String>,
    /// Raw ClientHello bytes (hex)
    pub handshake_bytes: Option<String>,
    /// Protocol flags
    pub protocol_flags: Vec<String>,
    /// TLS version used
    pub tls_version: Option<String>,
    /// Lowest protocol supported
    pub lowest_protocol: Option<String>,
    /// Highest protocol supported
    pub highest_protocol: Option<String>,
    /// Service types (HTTP, FTP, etc.)
    pub services: Vec<String>,
    /// Minimum DH bits
    pub min_dh_bits: Option<i32>,
    /// Maximum DH bits
    pub max_dh_bits: Option<i32>,
    /// Minimum RSA bits
    pub min_rsa_bits: Option<i32>,
    /// Maximum RSA bits
    pub max_rsa_bits: Option<i32>,
    /// Minimum ECDSA bits
    pub min_ecdsa_bits: Option<i32>,
    /// Supported curves
    pub curves: Vec<String>,
    /// Requires SHA-2
    pub requires_sha2: bool,
    /// Currently maintained/used
    pub current: bool,
}

/// Stable metadata describing how a bundled client profile can be exercised.
///
/// The source database contains historical ClientHello captures, while the
/// runtime simulator mostly uses a rustls-generated ClientHello. Keeping this
/// distinction explicit prevents a profile from being mistaken for a byte-
/// exact browser emulation.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ClientCompatibilityProfile {
    pub schema_version: String,
    pub id: String,
    pub family: String,
    pub version: Option<u32>,
    pub display_name: String,
    pub lifecycle: String,
    pub simulation_backend: String,
    pub simulation_support: String,
    pub limitations: Vec<String>,
}

impl ClientProfile {
    /// Return the stable compatibility contract for this profile.
    pub fn compatibility_profile(&self) -> ClientCompatibilityProfile {
        let family = self.short_id.split('_').next().unwrap_or_default();
        // Major version from the display name: the short ID drops the dots
        // (`android_90` is Android 9.0, `openssl_350` is OpenSSL 3.5.0).
        let version = ClientDatabase::name_version(&self.name).first().copied();
        let legacy_protocol = self
            .highest_protocol
            .as_deref()
            .is_some_and(|value| matches!(value, "0x0300" | "0x0301" | "0x0302"));
        let quic_profile = self
            .protocol_flags
            .iter()
            .any(|flag| flag.eq_ignore_ascii_case("quic"));
        // A TLS-record capture (not an SSLv2-format hello) can be replayed.
        let replayable_capture = self
            .handshake_bytes
            .as_deref()
            .is_some_and(|capture| capture.starts_with("16"));
        let mut limitations = Vec::new();
        let simulation_support = if quic_profile {
            limitations
                .push("QUIC transport is metadata-only in the TCP TLS simulator".to_string());
            "metadata_only"
        } else if legacy_protocol && replayable_capture {
            limitations.push(
                "TLS 1.0/1.1 and SSLv3 profiles are simulated by replaying the captured ClientHello"
                    .to_string(),
            );
            "captured_client_hello"
        } else if legacy_protocol {
            limitations.push(
                "TLS 1.0/1.1 and SSLv3 profiles without a TLS-record ClientHello capture are metadata-only"
                    .to_string(),
            );
            "metadata_only"
        } else if let Some(gap) = crate::client_sim::profile_crypto::rustls_offer_gap(self) {
            let support = if replayable_capture {
                "captured_client_hello"
            } else {
                "metadata_only"
            };
            limitations.push(format!(
                "This client {gap}, so it is simulated only by replaying its captured ClientHello"
            ));
            support
        } else {
            limitations.push(
                "Runtime simulation uses a rustls-generated ClientHello; the captured ClientHello is replayed only when the server refuses it"
                    .to_string(),
            );
            "rustls"
        };
        let simulation_backend = if simulation_support == "captured_client_hello" {
            "captured_client_hello"
        } else {
            "rustls"
        };

        ClientCompatibilityProfile {
            schema_version: CLIENT_COMPATIBILITY_PROFILE_SCHEMA_VERSION.to_string(),
            id: self.short_id.clone(),
            family: family.to_string(),
            version,
            display_name: self.name.clone(),
            lifecycle: if self.current { "current" } else { "legacy" }.to_string(),
            simulation_backend: simulation_backend.to_string(),
            simulation_support: simulation_support.to_string(),
            limitations,
        }
    }
}

/// Database of client profiles
pub struct ClientDatabase {
    /// All client profiles
    clients: Vec<ClientProfile>,
    /// Map from short ID to client
    by_id: HashMap<String, usize>,
}

impl ClientDatabase {
    /// Load client database from embedded data
    pub fn load() -> Result<Self> {
        let data = include_str!("../../data/client-simulation.txt");
        Self::parse(data)
    }

    /// Create an empty database (fallback for loading errors)
    pub fn empty() -> Self {
        Self {
            clients: Vec::new(),
            by_id: HashMap::new(),
        }
    }

    /// Parse client-simulation.txt format (bash array format)
    pub fn parse(data: &str) -> Result<Self> {
        let mut clients = Vec::new();
        let mut by_id = HashMap::new();

        let mut current_section = String::new();
        let mut current_values: Vec<String> = Vec::new();
        let mut all_sections: HashMap<String, Vec<String>> = HashMap::new();

        for (line_num, line) in data.lines().enumerate() {
            let line = line.trim();

            // Skip comments and empty lines
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            // Detect section start (e.g., "names+=(")
            if let Some((section, rest)) = line.split_once("+=(") {
                Self::append_section_values(
                    &mut all_sections,
                    &mut current_section,
                    &mut current_values,
                );

                current_section = section.trim().to_string();
                current_values.extend(Self::extract_array_values(rest)?);

                if rest.contains(')') {
                    Self::append_section_values(
                        &mut all_sections,
                        &mut current_section,
                        &mut current_values,
                    );
                }
                continue;
            }

            if current_section.is_empty() {
                return Err(crate::TlsError::ParseError {
                    message: format!("Unexpected client data line {}: {line}", line_num + 1),
                });
            }

            current_values.extend(Self::extract_array_values(line)?);

            // End of section
            if line.contains(')') {
                Self::append_section_values(
                    &mut all_sections,
                    &mut current_section,
                    &mut current_values,
                );
            }
        }

        Self::append_section_values(&mut all_sections, &mut current_section, &mut current_values);

        for section in all_sections.keys() {
            if !Self::is_known_section(section) {
                return Err(crate::TlsError::ParseError {
                    message: format!("Unknown client data section: {section}"),
                });
            }
        }

        // Build client profiles from sections
        if let Some(names) = all_sections.get("names") {
            for (i, name) in names.iter().enumerate() {
                let profile = ClientProfile {
                    name: name.clone(),
                    short_id: all_sections
                        .get("short")
                        .and_then(|v| v.get(i))
                        .cloned()
                        .ok_or_else(|| crate::TlsError::ParseError {
                            message: format!("Missing client data field short[{i}]"),
                        })?,
                    cipher_string: all_sections
                        .get("ch_ciphers")
                        .and_then(|v| v.get(i))
                        .cloned(),
                    tls13_ciphers: all_sections
                        .get("ciphersuites")
                        .and_then(|v| v.get(i))
                        .cloned(),
                    uses_sni: all_sections
                        .get("ch_sni")
                        .and_then(|v| v.get(i))
                        .map(|s| !s.is_empty())
                        .unwrap_or(true),
                    warning: all_sections.get("warning").and_then(|v| v.get(i)).cloned(),
                    handshake_bytes: all_sections
                        .get("handshakebytes")
                        .and_then(|v| v.get(i))
                        .cloned(),
                    protocol_flags: all_sections
                        .get("protos")
                        .and_then(|v| v.get(i))
                        .map(|s| s.split_whitespace().map(String::from).collect())
                        .unwrap_or_default(),
                    tls_version: all_sections.get("tlsvers").and_then(|v| v.get(i)).cloned(),
                    lowest_protocol: all_sections
                        .get("lowest_protocol")
                        .and_then(|v| v.get(i))
                        .cloned(),
                    highest_protocol: all_sections
                        .get("highest_protocol")
                        .and_then(|v| v.get(i))
                        .cloned(),
                    services: all_sections
                        .get("service")
                        .and_then(|v| v.get(i))
                        .map(|s| {
                            s.split(',')
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(String::from)
                                .collect()
                        })
                        .unwrap_or_default(),
                    min_dh_bits: Self::parse_optional_i32(&all_sections, "minDhBits", i)?,
                    max_dh_bits: Self::parse_optional_i32(&all_sections, "maxDhBits", i)?,
                    min_rsa_bits: Self::parse_optional_i32(&all_sections, "minRsaBits", i)?,
                    max_rsa_bits: Self::parse_optional_i32(&all_sections, "maxRsaBits", i)?,
                    min_ecdsa_bits: Self::parse_optional_i32(&all_sections, "minEcdsaBits", i)?,
                    curves: all_sections
                        .get("curves")
                        .and_then(|v| v.get(i))
                        .map(|s| {
                            s.split(|c: char| c == ':' || c.is_ascii_whitespace())
                                .filter(|s| !s.is_empty())
                                .map(String::from)
                                .collect()
                        })
                        .unwrap_or_default(),
                    requires_sha2: Self::parse_optional_bool(
                        &all_sections,
                        "requiresSha2",
                        i,
                        false,
                    )?,
                    current: Self::parse_optional_bool(&all_sections, "current", i, true)?,
                };

                if by_id.insert(profile.short_id.clone(), i).is_some() {
                    return Err(crate::TlsError::ParseError {
                        message: format!("Duplicate client data short id: {}", profile.short_id),
                    });
                }
                clients.push(profile);
            }
        }

        Ok(Self { clients, by_id })
    }

    fn is_known_section(section: &str) -> bool {
        matches!(
            section,
            "names"
                | "short"
                | "ch_ciphers"
                | "ciphersuites"
                | "ch_sni"
                | "warning"
                | "handshakebytes"
                | "protos"
                | "tlsvers"
                | "lowest_protocol"
                | "highest_protocol"
                | "service"
                | "minDhBits"
                | "maxDhBits"
                | "minRsaBits"
                | "maxRsaBits"
                | "minEcdsaBits"
                | "curves"
                | "requiresSha2"
                | "current"
                | "alpn"
                | "ja3"
                | "ja4"
        )
    }

    fn append_section_values(
        all_sections: &mut HashMap<String, Vec<String>>,
        current_section: &mut String,
        current_values: &mut Vec<String>,
    ) {
        if current_section.is_empty() {
            return;
        }

        all_sections
            .entry(std::mem::take(current_section))
            .or_default()
            .append(current_values);
    }

    fn extract_array_values(line: &str) -> Result<Vec<String>> {
        let mut values = Vec::new();
        let mut current = String::new();
        let mut in_quote = false;
        let mut in_token = false;
        let mut escape_next = false;

        for ch in line.chars() {
            if escape_next {
                current.push(ch);
                escape_next = false;
                continue;
            }

            if in_quote {
                match ch {
                    '\\' => escape_next = true,
                    '"' => {
                        values.push(std::mem::take(&mut current));
                        in_quote = false;
                        in_token = false;
                    }
                    _ => current.push(ch),
                }
                continue;
            }

            match ch {
                '"' => {
                    current.clear();
                    in_quote = true;
                    in_token = true;
                }
                ')' => {
                    if in_token {
                        values.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                    break;
                }
                '(' => {}
                '#' => break,
                ch if ch.is_ascii_whitespace() => {
                    if in_token {
                        values.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                }
                _ => {
                    current.push(ch);
                    in_token = true;
                }
            }
        }

        if in_quote {
            return Err(crate::TlsError::ParseError {
                message: "Unterminated quoted value in client data".to_string(),
            });
        }

        if in_token && !in_quote {
            values.push(current);
        }

        Ok(values)
    }

    fn parse_bool(value: &str) -> Option<bool> {
        match value.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        }
    }

    fn parse_optional_i32(
        sections: &HashMap<String, Vec<String>>,
        field: &str,
        index: usize,
    ) -> Result<Option<i32>> {
        let Some(raw) = sections.get(field).and_then(|values| values.get(index)) else {
            return Ok(None);
        };
        let value = raw.trim();
        if value.is_empty() {
            return Ok(None);
        }
        value
            .parse()
            .map(Some)
            .map_err(|e| crate::TlsError::ParseError {
                message: format!("Invalid client data field {field}[{index}]='{value}': {e}"),
            })
    }

    fn parse_optional_bool(
        sections: &HashMap<String, Vec<String>>,
        field: &str,
        index: usize,
        default: bool,
    ) -> Result<bool> {
        let Some(raw) = sections.get(field).and_then(|values| values.get(index)) else {
            return Ok(default);
        };
        let value = raw.trim();
        if value.is_empty() {
            return Ok(default);
        }
        Self::parse_bool(value).ok_or_else(|| crate::TlsError::ParseError {
            message: format!("Invalid client data field {field}[{index}]='{value}'"),
        })
    }

    /// Get client by ID
    pub fn get_by_id(&self, id: &str) -> Option<&ClientProfile> {
        self.by_id.get(id).and_then(|&i| self.clients.get(i))
    }

    /// Find the most recent current client in a family.
    ///
    /// Clients are grouped by the `<family>_` prefix of their `short_id`
    /// (e.g. `chrome_101_win10` -> family `chrome`; Chrome also covers the
    /// `chromium_` profiles, the same browser engine and handshake), and the
    /// one with the highest version in its display name is returned. The
    /// short ID drops the dots of a version (`android_90` is Android 9.0), so
    /// its digits would rank Android 9.0 above Android 15. This lets callers
    /// select representative recent clients without hard-coding version IDs
    /// that go stale as the bundled client database is updated.
    pub fn latest_by_family(&self, family: &str) -> Option<&ClientProfile> {
        self.clients
            .iter()
            .filter(|client| client.current && Self::in_family(&client.short_id, family))
            .max_by_key(|client| Self::name_version(&client.name))
    }

    fn in_family(short_id: &str, family: &str) -> bool {
        let prefix = short_id.split('_').next().unwrap_or_default();
        prefix == family || (family == "chrome" && prefix == "chromium")
    }

    /// Dotted version that follows the product in a display name:
    /// "Android 9.0 (native)" -> [9, 0], "Android 11/12" -> [11],
    /// "Thunderbird (91.9)" -> [91, 9].
    fn name_version(name: &str) -> Vec<u32> {
        let word = name
            .split_whitespace()
            .nth(1)
            .unwrap_or_default()
            .trim_start_matches('(');
        let dotted: String = word
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        dotted
            .split('.')
            .map_while(|part| part.parse().ok())
            .collect()
    }

    /// Get current/maintained clients only
    pub fn current_clients(&self) -> Vec<&ClientProfile> {
        self.clients.iter().filter(|c| c.current).collect()
    }

    /// Return the versioned compatibility contract for every bundled profile.
    pub fn compatibility_profiles(&self) -> Vec<ClientCompatibilityProfile> {
        self.clients
            .iter()
            .map(ClientProfile::compatibility_profile)
            .collect()
    }

    /// Get clients by service
    pub fn by_service(&self, service: &str) -> Vec<&ClientProfile> {
        self.clients
            .iter()
            .filter(|c| c.services.iter().any(|s| s.eq_ignore_ascii_case(service)))
            .collect()
    }

    /// Get client count
    pub fn count(&self) -> usize {
        self.clients.len()
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_database() {
        let db = ClientDatabase::load();
        assert!(db.is_ok());

        let db = db.expect("test assertion should succeed");
        assert!(db.count() > 0);
    }

    #[test]
    fn cached_client_database_reports_parse_errors() {
        let error = cache_client_database(ClientDatabase::parse("unexpected input"))
            .err()
            .expect("failed database initialization should remain an error");

        assert!(error.contains("Failed to load embedded client database"));
        assert!(error.contains("Unexpected client data line"));

        let client_error = client_db_from(&Err(error))
            .err()
            .expect("cached database failures should become application errors");
        assert!(
            client_error
                .to_string()
                .contains("Failed to load embedded client database")
        );
    }

    #[test]
    fn empty_database_queries_return_empty_results() {
        let db = ClientDatabase::empty();

        assert_eq!(db.count(), 0);
        assert!(db.get_by_id("missing").is_none());
        assert!(db.latest_by_family("missing").is_none());
        assert!(db.current_clients().is_empty());
        assert!(db.compatibility_profiles().is_empty());
        assert!(db.by_service("http").is_empty());
    }

    #[test]
    fn parser_accepts_data_without_a_names_section_as_empty() {
        let db = ClientDatabase::parse("# no client profiles\n")
            .expect("a file without a names section should produce an empty database");

        assert_eq!(db.count(), 0);
    }

    #[test]
    fn parser_unescapes_quoted_values_and_classifies_quic_as_metadata_only() {
        let data = r#"
names+=("Client \"A\" \\ # marker")
short+=("test_1")
protos+=("QUIC")
service+=(HTTP # trailing comment
)
"#;

        let db = ClientDatabase::parse(data).expect("escaped profile should parse");
        let profile = db.get_by_id("test_1").expect("profile should exist");
        assert_eq!(profile.name, "Client \"A\" \\ # marker");
        assert_eq!(profile.services, ["HTTP"]);

        let compatibility = profile.compatibility_profile();
        assert_eq!(compatibility.simulation_support, "metadata_only");
        assert!(
            compatibility
                .limitations
                .iter()
                .any(|limitation| limitation.contains("QUIC transport"))
        );
    }

    #[test]
    fn test_current_clients_filter() {
        let db = client_db().expect("embedded client database should load");
        let current = db.current_clients();

        for client in current {
            assert!(client.current);
        }
    }

    #[test]
    fn test_latest_by_family_picks_highest_version() {
        // The bundled database must resolve every popular family, otherwise
        // simulate_popular_clients would silently run zero simulations.
        let db = client_db().expect("embedded client database should load");
        let latest = |family| {
            db.latest_by_family(family)
                .expect("a bundled client should exist for each popular family")
                .short_id
                .as_str()
        };
        // Chromium 137 is newer than Chrome 101, and Android 15 than Android
        // 9.0, whose short ID `android_90` used to win on its digits.
        assert_eq!(latest("chrome"), "chromium_137_win11");
        assert_eq!(latest("firefox"), "firefox_137_win11");
        assert_eq!(latest("edge"), "edge_133_win11_23h2");
        assert_eq!(latest("android"), "android_15");
        assert!(latest("safari").starts_with("safari_184_"));
    }

    #[test]
    fn name_version_reads_the_dotted_version_after_the_product() {
        assert_eq!(ClientDatabase::name_version("Android 9.0 (native)"), [9, 0]);
        assert_eq!(ClientDatabase::name_version("Android 11/12 (native)"), [11]);
        assert_eq!(
            ClientDatabase::name_version("Firefox 10.0.12 ESR Win 7"),
            [10, 0, 12]
        );
        assert_eq!(ClientDatabase::name_version("Thunderbird (91.9)"), [91, 9]);
        assert!(ClientDatabase::name_version("Android").is_empty());
        assert!(ClientDatabase::in_family("chromium_137_win11", "chrome"));
        assert!(!ClientDatabase::in_family("chromium_137_win11", "firefox"));
    }

    #[test]
    fn test_by_service_and_lookup_by_id() {
        let data = r#"
names+=(
"Client A"
)
short+=(
"client_a"
)
service+=(
"HTTP,FTP"
)
"#;

        let db = ClientDatabase::parse(data).expect("test assertion should succeed");
        let by_http = db.by_service("http");
        assert_eq!(by_http.len(), 1);
        assert_eq!(by_http[0].short_id, "client_a");

        let by_ftp = db.by_service("FTP");
        assert_eq!(by_ftp.len(), 1);

        let profile = db.get_by_id("client_a").expect("client should exist");
        assert_eq!(profile.name, "Client A");
    }

    #[test]
    fn compatibility_profiles_are_versioned_and_classify_legacy_clients() {
        let db = client_db().expect("embedded client database should load");
        let profiles = db.compatibility_profiles();
        assert!(!profiles.is_empty());
        assert!(
            profiles.iter().all(
                |profile| profile.schema_version == CLIENT_COMPATIBILITY_PROFILE_SCHEMA_VERSION
            )
        );

        // Safari 6 offers only CBC suites: rustls cannot imitate it.
        let cbc_only = profiles
            .iter()
            .find(|profile| profile.id == "safari_6_ios601")
            .expect("Safari 6 profile should be present");
        assert_eq!(cbc_only.simulation_support, "captured_client_hello");
        assert_eq!(cbc_only.simulation_backend, "captured_client_hello");
        assert!(cbc_only.limitations[0].contains("no cipher suite"));
        let mut uncaptured = db
            .get_by_id("safari_6_ios601")
            .expect("Safari 6 profile")
            .clone();
        uncaptured.handshake_bytes = None;
        assert_eq!(
            uncaptured.compatibility_profile().simulation_support,
            "metadata_only"
        );

        let modern = profiles
            .iter()
            .find(|profile| profile.id == "chrome_101_win10")
            .expect("modern Chrome profile should be present");
        assert_eq!(modern.family, "chrome");
        assert_eq!(modern.version, Some(101));
        assert_eq!(modern.lifecycle, "current");
        assert_eq!(modern.simulation_backend, "rustls");

        // The version is the major version from the display name, not the
        // digits of the short ID (`android_90` -> 90, `openssl_350` -> 350).
        let version_of = |id: &str| {
            profiles
                .iter()
                .find(|profile| profile.id == id)
                .map(|profile| (profile.family.as_str(), profile.version))
        };
        assert_eq!(version_of("android_90"), Some(("android", Some(9))));
        assert_eq!(version_of("android_X"), Some(("android", Some(10))));
        assert_eq!(version_of("android_15"), Some(("android", Some(15))));
        assert_eq!(version_of("openssl_350"), Some(("openssl", Some(3))));
        assert_eq!(version_of("openssl_098y"), Some(("openssl", Some(0))));
        assert_eq!(version_of("safari_184_osx_154"), Some(("safari", Some(18))));
        assert_eq!(version_of("java_80442"), Some(("java", Some(8))));
        assert_eq!(
            version_of("thunderbird_91_9"),
            Some(("thunderbird", Some(91)))
        );
        assert_eq!(version_of("baidu_jan_2015"), Some(("baidu", None)));

        let legacy = profiles
            .iter()
            .find(|profile| profile.id == "android_237")
            .expect("legacy Android profile should be present");
        assert_eq!(legacy.simulation_support, "captured_client_hello");
        assert_eq!(legacy.simulation_backend, "captured_client_hello");
        assert!(
            legacy
                .limitations
                .iter()
                .any(|limitation| limitation.contains("replaying the captured ClientHello"))
        );

        // An SSLv2-format hello (IE 6) cannot be replayed.
        let sslv2 = profiles
            .iter()
            .find(|profile| profile.id == "ie_6_xp")
            .expect("IE 6 profile should be present");
        assert_eq!(sslv2.simulation_support, "metadata_only");
        assert_eq!(sslv2.simulation_backend, "rustls");
        assert!(
            sslv2
                .limitations
                .iter()
                .any(|limitation| limitation.contains("metadata-only"))
        );
    }

    #[test]
    fn test_parse_accumulates_repeated_single_value_sections() {
        let data = r#"
names+=("Client A")
short+=("client_a")
current+=(true)
names+=("Client B")
short+=("client_b")
current+=(false)
"#;

        let db = ClientDatabase::parse(data).expect("test assertion should succeed");

        assert_eq!(db.count(), 2);
        assert_eq!(
            db.get_by_id("client_a")
                .expect("client A should exist")
                .name,
            "Client A"
        );
        let client_b = db.get_by_id("client_b").expect("client B should exist");
        assert_eq!(client_b.name, "Client B");
        assert!(!client_b.current);
    }

    #[test]
    fn test_parse_preserves_empty_quoted_values_for_column_alignment() {
        let data = r#"
names+=("Client A")
short+=("client_a")
ch_sni+=("")
names+=("Client B")
short+=("client_b")
ch_sni+=("SNI")
"#;

        let db = ClientDatabase::parse(data).expect("test assertion should succeed");

        assert!(!db.get_by_id("client_a").expect("client A").uses_sni);
        assert!(db.get_by_id("client_b").expect("client B").uses_sni);
    }

    #[test]
    fn array_value_parser_ignores_opening_parentheses() {
        assert_eq!(
            ClientDatabase::extract_array_values("(alpha \"two words\")").unwrap(),
            ["alpha", "two words"]
        );
    }

    #[test]
    fn test_parse_splits_curves_on_colons_and_whitespace() {
        let data = r#"
names+=("Client A")
short+=("client_a")
curves+=("X25519:secp256r1 secp384r1")
"#;

        let db = ClientDatabase::parse(data).expect("test assertion should succeed");
        let client = db.get_by_id("client_a").expect("client should exist");

        assert_eq!(client.curves, ["X25519", "secp256r1", "secp384r1"]);
    }

    #[test]
    fn parser_accepts_multiline_values_and_defaults_empty_optional_fields() {
        let data = r#"
names+=(ClientA
)
short+=(test_1)
minDhBits+=("")
current+=("")
"#;

        let db = ClientDatabase::parse(data).expect("multiline profile should parse");
        let profile = db.get_by_id("test_1").expect("profile should exist");

        assert_eq!(profile.name, "ClientA");
        assert_eq!(profile.min_dh_bits, None);
        assert!(profile.current, "empty current field uses the default");
    }

    #[test]
    fn test_parse_rejects_invalid_client_fields() {
        for (field, value) in [("minRsaBits", "not-a-number"), ("current", "maybe")] {
            let data = format!(
                r#"
names+=("Client A")
short+=("client_a")
{field}+=("{value}")
"#
            );

            let err = ClientDatabase::parse(&data)
                .err()
                .expect("invalid client field should fail");
            assert!(
                err.to_string()
                    .contains(&format!("Invalid client data field {field}")),
                "{field}"
            );
        }
    }

    #[test]
    fn test_parse_rejects_unterminated_quoted_value() {
        let data = r#"
names+=("Client A)
short+=("client_a")
"#;

        let err = ClientDatabase::parse(data)
            .err()
            .expect("unterminated quoted value should fail");
        assert!(
            err.to_string()
                .contains("Unterminated quoted value in client data")
        );
    }

    #[test]
    fn test_parse_rejects_unexpected_line_outside_section() {
        let data = r#"
names=("Client A")
short+=("client_a")
"#;

        let err = ClientDatabase::parse(data)
            .err()
            .expect("unexpected line should fail");

        assert!(err.to_string().contains("Unexpected client data line"));
    }

    #[test]
    fn test_parse_rejects_invalid_short_ids() {
        for (case, data, expected) in [
            (
                "missing",
                r#"
names+=("Client A" "Client B")
short+=("client_a")
"#,
                "Missing client data field short[1]",
            ),
            (
                "duplicate",
                r#"
names+=("Client A" "Client B")
short+=("client_a" "client_a")
"#,
                "Duplicate client data short id",
            ),
        ] {
            let err = ClientDatabase::parse(data)
                .err()
                .expect("invalid short id should fail");
            assert!(err.to_string().contains(expected), "{case}");
        }
    }

    #[test]
    fn test_parse_rejects_unknown_section() {
        let data = r#"
names+=("Client A")
short+=("client_a")
requireseha2+=(true)
"#;

        let err = ClientDatabase::parse(data)
            .err()
            .expect("unknown section should fail");

        assert!(err.to_string().contains("Unknown client data section"));
    }

    #[test]
    fn test_load_database_keeps_legacy_clients_out_of_current_set() {
        let db = ClientDatabase::load().expect("embedded client database should load");
        let legacy = db
            .get_by_id("android_237")
            .expect("legacy Android profile should exist");

        assert!(!legacy.current);
        assert!(db.get_by_id("android_81").expect("current profile").current);
        assert!(db.current_clients().len() < db.count());
    }
}
