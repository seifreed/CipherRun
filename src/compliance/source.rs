use crate::application::ComplianceFrameworkSource;
use crate::compliance::framework::ComplianceFramework;
use crate::compliance::loader::FrameworkLoader;
use serde::Deserialize;
use std::path::Path;

use super::contract::{RulePackMetadata, RulePackSource};

const MAX_FRAMEWORK_FILE_BYTES: u64 = 1024 * 1024;

pub struct BuiltinFrameworkSource;

#[derive(Deserialize)]
struct RulePackHeader {
    rule_pack: RulePackDeclaration,
}

#[derive(Deserialize)]
struct RulePackDeclaration {
    version: String,
    source: RulePackSource,
}

impl BuiltinFrameworkSource {
    fn read_framework_file(path: &Path) -> crate::Result<String> {
        let size = std::fs::metadata(path)
            .map_err(|e| {
                crate::error::TlsError::Other(format!(
                    "Failed to inspect framework file '{}': {}",
                    path.display(),
                    e
                ))
            })?
            .len();
        if size > MAX_FRAMEWORK_FILE_BYTES {
            return Err(crate::error::TlsError::ConfigError {
                message: format!(
                    "Framework file '{}' is too large: {} bytes (max {})",
                    path.display(),
                    size,
                    MAX_FRAMEWORK_FILE_BYTES
                ),
            });
        }
        std::fs::read_to_string(path).map_err(|e| {
            crate::error::TlsError::Other(format!(
                "Failed to read framework file '{}': {}",
                path.display(),
                e
            ))
        })
    }

    pub fn load_from_file<P: AsRef<Path>>(path: P) -> crate::Result<ComplianceFramework> {
        let path_ref = path.as_ref();
        let content = Self::read_framework_file(path_ref)?;
        FrameworkLoader::load_from_string(&content).map_err(|e| {
            crate::error::TlsError::Other(format!(
                "Failed to parse framework YAML '{}': {}",
                path_ref.display(),
                e
            ))
        })
    }

    /// YAML of a bundled framework: the on-disk copy when present (operators
    /// may override a bundled framework), otherwise the embedded one.
    pub(crate) fn content(framework_id: &str) -> crate::Result<String> {
        let filename = Self::builtin_filename(framework_id)?;
        let data_path = format!("data/compliance/{filename}");
        Self::content_at_path(framework_id, filename, Path::new(&data_path))
    }

    pub fn metadata(framework_id: &str) -> crate::Result<RulePackMetadata> {
        let filename = Self::builtin_filename(framework_id)?;
        let data_path = format!("data/compliance/{filename}");
        Self::metadata_at_path(framework_id, filename, Path::new(&data_path))
    }

    fn metadata_at_path(
        framework_id: &str,
        filename: &str,
        path: &Path,
    ) -> crate::Result<RulePackMetadata> {
        let content = Self::content_at_path(framework_id, filename, path)?;
        Self::metadata_from_content(&content)
    }

    fn content_at_path(framework_id: &str, filename: &str, path: &Path) -> crate::Result<String> {
        let disk_content = if path.exists() {
            Some(Self::read_framework_file(path)?)
        } else {
            None
        };
        Self::metadata_content(framework_id, filename, disk_content)
    }

    fn metadata_content(
        framework_id: &str,
        filename: &str,
        disk_content: Option<String>,
    ) -> crate::Result<String> {
        match disk_content {
            Some(content) => Ok(content),
            None => Self::builtin_embedded(filename)
                .map(str::to_string)
                .ok_or_else(|| crate::error::TlsError::ConfigError {
                    message: format!("No embedded framework available for: {framework_id}"),
                }),
        }
    }

    fn metadata_from_content(content: &str) -> crate::Result<RulePackMetadata> {
        let header: RulePackHeader = serde_saphyr::from_str(content).map_err(|error| {
            crate::error::TlsError::ConfigError {
                message: format!("Invalid rule pack metadata: {error}"),
            }
        })?;
        let declaration = header.rule_pack;
        if declaration.version.trim().is_empty()
            || declaration.source.organization.trim().is_empty()
            || declaration.source.document.trim().is_empty()
            || declaration.source.version.trim().is_empty()
            || declaration.source.publication_date.trim().is_empty()
            || declaration.source.url.trim().is_empty()
            || declaration.source.last_reviewed_at.trim().is_empty()
        {
            return Err(crate::error::TlsError::ConfigError {
                message: "Rule pack metadata fields cannot be empty".to_string(),
            });
        }
        let digest = ring::digest::digest(&ring::digest::SHA256, content.as_bytes());
        Ok(RulePackMetadata {
            version: declaration.version,
            source: declaration.source,
            content_sha256: hex::encode(digest.as_ref()),
        })
    }

    pub fn list_frameworks() -> Vec<(&'static str, &'static str)> {
        vec![
            (
                "pci-dss-v4",
                "PCI-DSS v4.0.1 - Payment Card Industry Data Security Standard",
            ),
            (
                "nist-sp800-52r2",
                "NIST SP 800-52 Revision 2 - Guidelines for TLS",
            ),
            (
                "hipaa",
                "HIPAA - Health Insurance Portability and Accountability Act",
            ),
            ("soc2", "SOC 2 - Service Organization Control 2"),
            ("mozilla-modern", "Mozilla Modern TLS Configuration"),
            (
                "mozilla-intermediate",
                "Mozilla Intermediate TLS Configuration",
            ),
            (
                "gdpr",
                "GDPR - General Data Protection Regulation (encryption requirements)",
            ),
            (
                "nist-sp800-131a",
                "NIST SP 800-131A Rev 3 Initial Public Draft - Cryptographic Algorithm Transitions",
            ),
            (
                "nist-fips-pqc",
                "NIST FIPS 203/204 - Post-Quantum Readiness",
            ),
        ]
    }

    fn builtin_filename(framework_id: &str) -> crate::Result<&'static str> {
        match framework_id {
            "pci-dss-v4" | "pci-dss" | "pci" => Ok("pci_dss_v4.yaml"),
            "nist-sp800-52r2" | "nist" => Ok("nist_sp800_52r2.yaml"),
            "hipaa" => Ok("hipaa.yaml"),
            "soc2" | "soc-2" => Ok("soc2.yaml"),
            "mozilla-modern" | "modern" => Ok("mozilla_modern.yaml"),
            "mozilla-intermediate" | "intermediate" => Ok("mozilla_intermediate.yaml"),
            "gdpr" => Ok("gdpr.yaml"),
            "nist-sp800-131a" | "sp800-131a" | "nist-131a" => Ok("nist_sp800_131a_r3.yaml"),
            "nist-fips-pqc" | "fips-pqc" | "pqc" => Ok("nist_fips_pqc.yaml"),
            // The ID comes straight from --compliance (or the API path), so
            // report it as the caller's input rather than a hidden config error.
            _ => Err(crate::error::TlsError::InvalidInput {
                message: format!(
                    "Unknown framework ID: {}. Supported: pci-dss-v4, nist-sp800-52r2, hipaa, soc2, mozilla-modern, mozilla-intermediate, gdpr, nist-sp800-131a, nist-fips-pqc",
                    framework_id
                ),
            }),
        }
    }

    /// Embedded copy of each builtin framework YAML, bundled into the binary so
    /// compliance scanning works when running outside the source tree — matching
    /// how every other data file (cert stores, cipher mapping, fingerprints) is
    /// embedded via `include_str!`. Keyed by the canonical filename returned by
    /// [`Self::builtin_filename`], so the set is always exhaustive.
    fn builtin_embedded(filename: &str) -> Option<&'static str> {
        let content = match filename {
            "pci_dss_v4.yaml" => include_str!("../../data/compliance/pci_dss_v4.yaml"),
            "nist_sp800_52r2.yaml" => include_str!("../../data/compliance/nist_sp800_52r2.yaml"),
            "hipaa.yaml" => include_str!("../../data/compliance/hipaa.yaml"),
            "soc2.yaml" => include_str!("../../data/compliance/soc2.yaml"),
            "mozilla_modern.yaml" => include_str!("../../data/compliance/mozilla_modern.yaml"),
            "mozilla_intermediate.yaml" => {
                include_str!("../../data/compliance/mozilla_intermediate.yaml")
            }
            "gdpr.yaml" => include_str!("../../data/compliance/gdpr.yaml"),
            "nist_sp800_131a_r3.yaml" => {
                include_str!("../../data/compliance/nist_sp800_131a_r3.yaml")
            }
            "nist_fips_pqc.yaml" => include_str!("../../data/compliance/nist_fips_pqc.yaml"),
            _ => return None,
        };
        Some(content)
    }

    fn load_embedded_framework(
        framework_id: &str,
        filename: &str,
    ) -> crate::Result<ComplianceFramework> {
        let embedded = Self::builtin_embedded(filename).ok_or_else(|| {
            crate::error::TlsError::ConfigError {
                message: format!("No embedded framework available for: {framework_id}"),
            }
        })?;
        Self::load_embedded_content(filename, embedded)
    }

    fn load_embedded_content(filename: &str, embedded: &str) -> crate::Result<ComplianceFramework> {
        Self::metadata_from_content(embedded)?;
        FrameworkLoader::load_from_string(embedded).map_err(|error| {
            crate::error::TlsError::Other(format!(
                "Failed to parse embedded framework '{filename}': {error}"
            ))
        })
    }

    fn load_framework_from_path(
        &self,
        framework_id: &str,
        filename: &str,
        path: &Path,
    ) -> crate::Result<ComplianceFramework> {
        if path.exists() {
            let content = Self::read_framework_file(path)?;
            Self::metadata_from_content(&content)?;
            return Self::load_from_file(path);
        }

        Self::load_embedded_framework(framework_id, filename)
    }
}

impl ComplianceFrameworkSource for BuiltinFrameworkSource {
    fn load_framework(&self, framework_id: &str) -> crate::Result<ComplianceFramework> {
        let filename = Self::builtin_filename(framework_id)?;
        // Prefer an on-disk copy when present so operators can override a bundled
        // framework, but fall back to the embedded copy so the binary works when
        // run outside the source tree.
        let data_path = format!("data/compliance/{}", filename);
        self.load_framework_from_path(framework_id, filename, Path::new(&data_path))
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;

    /// The rule pack version the bundled HIPAA pack declares, read from the
    /// embedded copy so these tests follow pack version bumps.
    fn bundled_hipaa_version() -> String {
        let embedded = BuiltinFrameworkSource::builtin_embedded("hipaa.yaml")
            .expect("HIPAA framework should be embedded");
        let marker = "\n  version: \"";
        let start = embedded.find(marker).expect("rule pack version") + marker.len();
        let end = start + embedded[start..].find('"').expect("closing quote");
        embedded[start..end].to_string()
    }

    #[test]
    fn test_every_listed_framework_has_a_parseable_embedded_copy() {
        for (framework_id, _) in BuiltinFrameworkSource::list_frameworks() {
            let filename = BuiltinFrameworkSource::builtin_filename(framework_id)
                .expect("listed framework must map to a filename");
            let embedded =
                BuiltinFrameworkSource::builtin_embedded(filename).unwrap_or_else(|| {
                    panic!("framework '{framework_id}' ({filename}) has no embedded copy")
                });
            FrameworkLoader::load_from_string(embedded).unwrap_or_else(|e| {
                panic!("embedded framework '{framework_id}' failed to parse: {e}")
            });
            let metadata = BuiltinFrameworkSource::metadata_from_content(embedded)
                .unwrap_or_else(|e| panic!("embedded framework '{framework_id}' metadata: {e}"));
            assert_eq!(metadata.content_sha256.len(), 64);
        }
    }

    #[test]
    fn fips_pqc_static_rsa_rule_does_not_flag_ecdhe_rsa_suites() {
        let framework =
            BuiltinFrameworkSource::load_embedded_framework("nist-fips-pqc", "nist_fips_pqc.yaml")
                .expect("bundled framework should load");
        let requirement = framework
            .requirements
            .iter()
            .find(|requirement| requirement.id == "FIPS-PQC-1.1")
            .expect("static RSA requirement should exist");
        let rule = &requirement.rules[0];

        assert!(rule.matches_denied_pattern("TLS_RSA_WITH_AES_128_GCM_SHA256"));
        for ephemeral in [
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
            "ECDHE-RSA-AES128-GCM-SHA256",
        ] {
            assert!(!rule.matches_denied_pattern(ephemeral), "{ephemeral}");
        }
    }

    /// The suites a bundled cipher requirement accepts, judged by the rule
    /// engine itself on a one-suite assessment.
    fn requirement_accepts_suite(framework_id: &str, requirement_id: &str, iana: &str) -> bool {
        use crate::ciphers::tester::{CipherCounts, CipherOrder, ProtocolCipherSummary};
        use crate::protocols::Protocol;

        let filename =
            BuiltinFrameworkSource::builtin_filename(framework_id).expect("bundled framework id");
        let framework = BuiltinFrameworkSource::load_embedded_framework(framework_id, filename)
            .expect("bundled framework should load");
        let requirement = framework
            .requirements
            .iter()
            .find(|requirement| requirement.id == requirement_id)
            .expect("requirement should exist");
        let protocol = if iana.contains("_WITH_") {
            Protocol::TLS12
        } else {
            Protocol::TLS13
        };
        let cipher = crate::ciphers::CipherSuite {
            hexcode: String::new(),
            openssl_name: iana.to_string(),
            iana_name: iana.to_string(),
            protocol: protocol.to_string(),
            key_exchange: String::new(),
            authentication: String::new(),
            encryption: String::new(),
            mac: String::new(),
            bits: 128,
            export: false,
        };
        let assessment = crate::application::ScanAssessment {
            ciphers: std::collections::HashMap::from([(
                protocol,
                ProtocolCipherSummary {
                    protocol,
                    supported_ciphers: vec![cipher],
                    server_ordered: false,
                    cipher_order: CipherOrder::Client,
                    server_preference: Vec::new(),
                    preferred_cipher: None,
                    counts: CipherCounts::default(),
                    avg_handshake_time_ms: None,
                    failed_probes: 0,
                },
            )]),
            ..Default::default()
        };
        requirement.rules.iter().all(|rule| {
            crate::compliance::ComplianceChecker::check_ciphers(rule, &assessment)
                .expect("cipher rule should evaluate")
                .is_empty()
        })
    }

    #[test]
    fn mozilla_intermediate_accepts_only_the_guideline_cipher_suites() {
        for listed in [
            "TLS_AES_128_GCM_SHA256",
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        ] {
            assert!(
                requirement_accepts_suite("mozilla-intermediate", "MOZ-INT-2", listed),
                "{listed}"
            );
        }
        // Guidelines 6.0 list no CBC, DHE, static RSA or CCM suites.
        for unlisted in [
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
            "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
            "TLS_AES_128_CCM_SHA256",
        ] {
            assert!(
                !requirement_accepts_suite("mozilla-intermediate", "MOZ-INT-2", unlisted),
                "{unlisted}"
            );
        }
    }

    #[test]
    fn nist_sp800_52r2_accepts_only_listed_aes_cipher_suites() {
        for listed in [
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_128_CCM_8_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
            "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_PSK_DHE_WITH_AES_128_CCM_8",
            // Appendix D, RSA key transport during the transition period.
            "TLS_RSA_WITH_AES_128_GCM_SHA256",
        ] {
            assert!(
                requirement_accepts_suite("nist-sp800-52r2", "NIST-3.3.1", listed),
                "{listed}"
            );
        }
        // Not composed entirely of NIST-approved algorithms (Section 3.3.1).
        for unlisted in [
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
            "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256",
            "TLS_RSA_WITH_SEED_CBC_SHA",
        ] {
            assert!(
                !requirement_accepts_suite("nist-sp800-52r2", "NIST-3.3.1", unlisted),
                "{unlisted}"
            );
        }
    }

    /// HHS guidance (74 FR 42740) treats data in motion as encrypted when it
    /// complies with NIST SP 800-52, so HIPAA applies the SP 800-52r2 suite
    /// allow-list itself rather than a copy of it.
    #[test]
    fn hipaa_applies_the_nist_sp800_52r2_cipher_allow_list() {
        for listed in [
            "TLS_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_RSA_WITH_AES_128_GCM_SHA256",
        ] {
            assert!(
                requirement_accepts_suite("hipaa", "HIPAA-164.312-e-2-ii-cipher-suites", listed),
                "{listed}"
            );
        }
        for unlisted in [
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
        ] {
            assert!(
                !requirement_accepts_suite("hipaa", "HIPAA-164.312-e-2-ii-cipher-suites", unlisted),
                "{unlisted}"
            );
        }

        let hipaa = BuiltinFrameworkSource::load_embedded_framework("hipaa", "hipaa.yaml").unwrap();
        let nist = BuiltinFrameworkSource
            .load_framework("nist-sp800-52r2")
            .unwrap();
        assert_eq!(
            hipaa
                .get_requirement("HIPAA-164.312-e-2-ii-cipher-suites")
                .unwrap()
                .rules[0]
                .allowed,
            nist.get_requirement("NIST-3.3.1").unwrap().rules[0].allowed
        );
    }

    #[test]
    fn embedded_content_and_loader_cover_bundled_fallbacks() {
        let content = BuiltinFrameworkSource::metadata_content("hipaa", "hipaa.yaml", None)
            .expect("bundled metadata should be available without a source tree");
        let metadata = BuiltinFrameworkSource::metadata_from_content(&content)
            .expect("bundled metadata should parse");
        assert_eq!(metadata.version, bundled_hipaa_version());

        let framework = BuiltinFrameworkSource::load_embedded_framework("hipaa", "hipaa.yaml")
            .expect("bundled framework should load without a source tree");
        assert_eq!(framework.id, "hipaa");
    }

    #[test]
    fn embedded_fallback_reports_unknown_bundle_names() {
        assert!(
            BuiltinFrameworkSource::metadata_content("missing", "missing.yaml", None)
                .expect_err("unknown embedded framework should fail")
                .to_string()
                .contains("No embedded framework available")
        );
        assert!(
            BuiltinFrameworkSource::load_embedded_framework("missing", "missing.yaml")
                .expect_err("unknown embedded framework should fail")
                .to_string()
                .contains("No embedded framework available")
        );
    }

    #[test]
    fn metadata_uses_embedded_copy_when_source_tree_file_is_missing() {
        let temp_dir = tempfile::tempdir().expect("test assertion should succeed");
        let missing_path = temp_dir.path().join("missing-framework.yaml");

        let metadata =
            BuiltinFrameworkSource::metadata_at_path("hipaa", "hipaa.yaml", &missing_path)
                .expect("metadata should fall back to the bundled file");

        assert_eq!(metadata.version, bundled_hipaa_version());
    }

    #[test]
    fn framework_loader_uses_embedded_copy_when_source_tree_file_is_missing() {
        let temp_dir = tempfile::tempdir().expect("test assertion should succeed");
        let missing_path = temp_dir.path().join("missing-framework.yaml");

        let framework = BuiltinFrameworkSource
            .load_framework_from_path("hipaa", "hipaa.yaml", &missing_path)
            .expect("framework should fall back to the bundled file");

        assert_eq!(framework.id, "hipaa");
    }

    #[test]
    fn embedded_parse_failure_keeps_framework_context() {
        let embedded = BuiltinFrameworkSource::builtin_embedded("hipaa.yaml")
            .expect("HIPAA framework should be embedded")
            .replace(
                "      - type: ProtocolVersion",
                "      - type: CipherSuite\n        denied_patterns: ['[']\n      - type: ProtocolVersion",
            );
        let error = BuiltinFrameworkSource::load_embedded_content("broken.yaml", &embedded)
            .expect_err("invalid embedded rule pattern should fail");

        assert!(
            error
                .to_string()
                .contains("Failed to parse embedded framework")
        );
        assert!(error.to_string().contains("broken.yaml"));
    }

    #[test]
    fn test_load_from_file_rejects_oversized_framework_before_read() {
        let temp_dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = temp_dir.path().join("oversized-framework.yaml");
        let file = File::create(&path).expect("test assertion should succeed");
        file.set_len(MAX_FRAMEWORK_FILE_BYTES + 1)
            .expect("test assertion should succeed");

        let err = BuiltinFrameworkSource::load_from_file(&path)
            .expect_err("oversized framework should fail before reading");

        assert!(err.to_string().contains("Framework file"));
        assert!(err.to_string().contains("too large"));
    }

    #[test]
    fn test_load_from_file_parses_embedded_framework_copy() {
        let temp_dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = temp_dir.path().join("framework.yaml");
        let content = BuiltinFrameworkSource::builtin_embedded("hipaa.yaml")
            .expect("HIPAA framework should be embedded");
        std::fs::write(&path, content).expect("framework should write");

        let framework = BuiltinFrameworkSource::load_from_file(&path)
            .expect("valid framework file should parse");
        assert_eq!(framework.id, "hipaa");
    }

    #[test]
    fn test_framework_file_errors_cover_missing_invalid_utf8_and_invalid_yaml() {
        let temp_dir = tempfile::tempdir().expect("test assertion should succeed");
        let missing = temp_dir.path().join("missing.yaml");
        assert!(
            BuiltinFrameworkSource::load_from_file(&missing)
                .unwrap_err()
                .to_string()
                .contains("Failed to inspect framework file")
        );

        let invalid_utf8 = temp_dir.path().join("invalid-utf8.yaml");
        std::fs::write(&invalid_utf8, [0xff]).expect("invalid UTF-8 should write");
        assert!(
            BuiltinFrameworkSource::load_from_file(&invalid_utf8)
                .unwrap_err()
                .to_string()
                .contains("Failed to read framework file")
        );

        let invalid_yaml = temp_dir.path().join("invalid-yaml.yaml");
        std::fs::write(&invalid_yaml, "rule_pack: [").expect("invalid YAML should write");
        assert!(
            BuiltinFrameworkSource::load_from_file(&invalid_yaml)
                .unwrap_err()
                .to_string()
                .contains("Failed to parse framework YAML")
        );
    }

    #[test]
    fn test_rule_pack_metadata_rejects_invalid_document_and_empty_fields() {
        assert!(
            BuiltinFrameworkSource::metadata_from_content("not: [yaml")
                .unwrap_err()
                .to_string()
                .contains("Invalid rule pack metadata")
        );

        let valid = BuiltinFrameworkSource::builtin_embedded("hipaa.yaml")
            .expect("HIPAA framework should be embedded");
        let missing_version = valid.replace(
            &format!("version: \"{}\"", bundled_hipaa_version()),
            "version: \" \"",
        );
        assert_ne!(missing_version, valid);
        assert!(
            BuiltinFrameworkSource::metadata_from_content(&missing_version)
                .unwrap_err()
                .to_string()
                .contains("fields cannot be empty")
        );

        let unknown = BuiltinFrameworkSource::builtin_filename("unknown").unwrap_err();
        assert!(unknown.to_string().contains("Unknown framework ID"));
        assert!(matches!(
            unknown,
            crate::error::TlsError::InvalidInput { ref message } if message.contains("Supported: pci-dss-v4")
        ));
        assert!(BuiltinFrameworkSource::builtin_embedded("unknown.yaml").is_none());
    }
}
