// Framework loader - Parses compliance frameworks from YAML content

use crate::compliance::ComplianceFramework;
use crate::error::TlsError;

/// Framework loader for loading compliance frameworks from YAML files
pub struct FrameworkLoader;

impl FrameworkLoader {
    pub fn load_from_string(yaml_content: &str) -> crate::Result<ComplianceFramework> {
        let framework = Self::parse(yaml_content)?;
        Self::resolve_rule_references(framework)
    }

    fn parse(yaml_content: &str) -> crate::Result<ComplianceFramework> {
        let framework: ComplianceFramework =
            serde_saphyr::from_str(yaml_content).map_err(|e| TlsError::ParseError {
                message: format!("Failed to deserialize compliance framework YAML: {}", e),
            })?;
        Self::validate_regex_patterns(&framework)?;
        Ok(framework)
    }

    /// Put the rules of each `rules_from` reference ahead of the
    /// requirement's own rules. Only bundled frameworks can be referenced,
    /// and a referenced requirement cannot itself reference another, so
    /// resolution never recurses.
    fn resolve_rule_references(
        mut framework: ComplianceFramework,
    ) -> crate::Result<ComplianceFramework> {
        for requirement in &mut framework.requirements {
            let Some(reference) = &requirement.rules_from else {
                continue;
            };
            let content =
                crate::compliance::source::BuiltinFrameworkSource::content(&reference.framework)?;
            let referenced = Self::parse(&content)?;
            let source = referenced
                .get_requirement(&reference.requirement)
                .ok_or_else(|| TlsError::ParseError {
                    message: format!(
                        "Requirement '{}' reuses unknown requirement '{}' of framework '{}'",
                        requirement.id, reference.requirement, reference.framework
                    ),
                })?;
            if source.rules_from.is_some() {
                return Err(TlsError::ParseError {
                    message: format!(
                        "Requirement '{}' reuses '{}' of framework '{}', which itself reuses another requirement",
                        requirement.id, reference.requirement, reference.framework
                    ),
                });
            }
            let own_rules = std::mem::take(&mut requirement.rules);
            requirement.rules = source.rules.iter().cloned().chain(own_rules).collect();
        }
        Ok(framework)
    }

    fn validate_regex_patterns(framework: &ComplianceFramework) -> crate::Result<()> {
        for requirement in &framework.requirements {
            for rule in &requirement.rules {
                for pattern in &rule.denied_patterns {
                    regex::Regex::new(pattern).map_err(|_| TlsError::ParseError {
                        message: format!(
                            "Invalid regex in denied_patterns of requirement '{}': {:?}",
                            requirement.id, pattern
                        ),
                    })?;
                }
                for pattern in &rule.allowed_patterns {
                    regex::Regex::new(pattern).map_err(|_| TlsError::ParseError {
                        message: format!(
                            "Invalid regex in allowed_patterns of requirement '{}': {:?}",
                            requirement.id, pattern
                        ),
                    })?;
                }
                for pattern in &rule.preferred_patterns {
                    regex::Regex::new(pattern).map_err(|_| TlsError::ParseError {
                        message: format!(
                            "Invalid regex in preferred_patterns of requirement '{}': {:?}",
                            requirement.id, pattern
                        ),
                    })?;
                }
            }
        }
        Ok(())
    }

    pub fn load_from_file<P: AsRef<std::path::Path>>(
        path: P,
    ) -> crate::Result<ComplianceFramework> {
        crate::compliance::source::BuiltinFrameworkSource::load_from_file(path)
    }

    pub fn load_builtin(framework_id: &str) -> crate::Result<ComplianceFramework> {
        use crate::application::ComplianceFrameworkSource;
        crate::compliance::source::BuiltinFrameworkSource.load_framework(framework_id)
    }

    pub fn list_builtin_frameworks() -> Vec<(&'static str, &'static str)> {
        crate::compliance::source::BuiltinFrameworkSource::list_frameworks()
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn framework_yaml_with_pattern_field(field: &str) -> String {
        format!(
            "id: test\nname: Test framework\nversion: '1'\ndescription: Test framework\norganization: Test\nrequirements:\n  - id: test-1\n    name: Test\n    description: Test\n    category: Test\n    severity: low\n    rules:\n      - type: CipherSuite\n        {field}: ['[']\n"
        )
    }

    #[test]
    fn test_list_builtin_frameworks() {
        let frameworks = FrameworkLoader::list_builtin_frameworks();
        assert_eq!(frameworks.len(), 9);
        assert!(frameworks.iter().any(|(id, _)| *id == "pci-dss-v4"));
        assert!(frameworks.iter().any(|(id, _)| *id == "nist-sp800-52r2"));
        assert!(frameworks.iter().any(|(id, _)| *id == "nist-sp800-131a"));
        assert!(frameworks.iter().any(|(id, _)| *id == "nist-fips-pqc"));
    }

    #[test]
    fn test_every_listed_framework_is_loadable() {
        // Guards against a framework being advertised by `list_frameworks`
        // without a corresponding, parseable data file behind it.
        for (id, _) in FrameworkLoader::list_builtin_frameworks() {
            FrameworkLoader::load_builtin(id).expect("listed framework should load successfully");
        }
    }

    #[test]
    fn test_unknown_framework() {
        let result = FrameworkLoader::load_builtin("unknown-framework");
        assert!(result.is_err());
    }

    #[test]
    fn parses_json_compatible_custom_rule_values() {
        let yaml = r#"
id: test
name: Test
version: "1"
description: Test framework
organization: Test
requirements:
  - id: test-1
    name: Test
    description: Test
    category: Test
    severity: low
    rules:
      - type: Custom
        custom:
          enabled: true
          labels: [one, two]
          settings:
            retries: 3
"#;

        let framework = FrameworkLoader::load_from_string(yaml).unwrap();
        let custom = &framework.requirements[0].rules[0].custom_params["custom"];

        assert_eq!(custom["enabled"], serde_json::json!(true));
        assert_eq!(custom["labels"], serde_json::json!(["one", "two"]));
        assert_eq!(custom["settings"]["retries"], serde_json::json!(3));
    }

    fn framework_reusing(framework: &str, requirement: &str) -> String {
        format!(
            "id: test\nname: Test\nversion: '1'\ndescription: Test\norganization: Test\nrequirements:\n  - id: test-1\n    name: Test\n    description: Test\n    category: Test\n    severity: high\n    rules_from:\n      framework: {framework}\n      requirement: {requirement}\n    rules:\n      - type: Vulnerability\n"
        )
    }

    #[test]
    fn rules_from_puts_the_referenced_rules_before_the_requirement_rules() {
        let framework =
            FrameworkLoader::load_from_string(&framework_reusing("nist", "NIST-3.3.1")).unwrap();
        let nist = FrameworkLoader::load_builtin("nist-sp800-52r2").unwrap();
        let referenced = &nist.get_requirement("NIST-3.3.1").unwrap().rules;
        let rules = &framework.requirements[0].rules;

        assert_eq!(rules.len(), referenced.len() + 1);
        assert_eq!(rules[0].rule_type, "CipherSuite");
        assert_eq!(rules[0].allowed, referenced[0].allowed);
        assert_eq!(rules[referenced.len()].rule_type, "Vulnerability");
    }

    #[test]
    fn rules_from_rejects_unknown_and_chained_references() {
        let unknown_framework =
            FrameworkLoader::load_from_string(&framework_reusing("no-such-pack", "X-1"))
                .unwrap_err();
        assert!(
            unknown_framework
                .to_string()
                .contains("Unknown framework ID")
        );

        let unknown_requirement =
            FrameworkLoader::load_from_string(&framework_reusing("nist", "NIST-9.9")).unwrap_err();
        assert!(
            unknown_requirement
                .to_string()
                .contains("reuses unknown requirement 'NIST-9.9'"),
            "{unknown_requirement}"
        );

        // HIPAA-164.312-e-2-ii-cipher-suites itself reuses NIST-3.3.1.
        let chained = FrameworkLoader::load_from_string(&framework_reusing(
            "hipaa",
            "HIPAA-164.312-e-2-ii-cipher-suites",
        ))
        .unwrap_err();
        assert!(
            chained
                .to_string()
                .contains("itself reuses another requirement"),
            "{chained}"
        );
    }

    #[test]
    fn malformed_yaml_returns_a_parse_error() {
        let error = FrameworkLoader::load_from_string("requirements: [")
            .expect_err("malformed YAML should fail to deserialize");

        assert!(
            error
                .to_string()
                .contains("Failed to deserialize compliance framework YAML")
        );
    }

    #[test]
    fn invalid_regexes_in_all_pattern_fields_are_rejected() {
        for field in ["denied_patterns", "allowed_patterns", "preferred_patterns"] {
            let yaml = framework_yaml_with_pattern_field(field);
            let error = FrameworkLoader::load_from_string(&yaml)
                .expect_err("invalid pattern should fail framework validation");

            let message = error.to_string();
            assert!(message.contains("Invalid regex"), "{message}");
            assert!(message.contains(field), "{message}");
            assert!(message.contains("test-1"), "{message}");
        }
    }

    #[test]
    fn load_from_file_reads_a_framework_and_reports_missing_files() {
        let directory = tempfile::tempdir().expect("create temporary directory");
        let path = directory.path().join("custom.yaml");
        let yaml =
            framework_yaml_with_pattern_field("allowed_patterns").replace("['[']", "['TLS_.*']");
        std::fs::write(&path, yaml).expect("write framework YAML");

        let loaded = FrameworkLoader::load_from_file(&path).expect("load custom framework");
        assert_eq!(loaded.id, "test");
        assert_eq!(loaded.requirements.len(), 1);

        let missing = directory.path().join("missing.yaml");
        assert!(FrameworkLoader::load_from_file(missing).is_err());
    }
}
