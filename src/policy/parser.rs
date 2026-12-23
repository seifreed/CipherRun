// YAML policy parser and validator

use crate::Result;
use crate::policy::Policy;
use crate::protocols::Protocol;
use crate::security::sanitize_path;
use regex::Regex;
use std::path::{Path, PathBuf};
use std::str::FromStr;

const MAX_POLICY_EXTENDS_DEPTH: usize = 32;

pub trait PolicyDocumentSource: Send + Sync {
    fn read_to_string(&self, path: &Path) -> Result<String>;
}

struct NoopPolicyDocumentSource;

impl PolicyDocumentSource for NoopPolicyDocumentSource {
    fn read_to_string(&self, _path: &Path) -> Result<String> {
        Err(crate::TlsError::ConfigError {
            message: "No policy document source configured for this loader".to_string(),
        })
    }
}

/// Policy loader with support for inheritance
pub struct PolicyLoader<'a> {
    base_path: PathBuf,
    source: &'a dyn PolicyDocumentSource,
}

impl<'a> PolicyLoader<'a> {
    /// Create a new policy loader with a base path and document source.
    pub fn from_source(
        base_path: impl Into<PathBuf>,
        source: &'a dyn PolicyDocumentSource,
    ) -> Self {
        Self {
            base_path: base_path.into(),
            source,
        }
    }

    /// Load a policy from a file path
    pub fn load(&self, policy_path: &Path) -> Result<Policy> {
        self.load_with_stack(policy_path, &mut Vec::new())
    }

    fn load_with_stack(
        &self,
        policy_path: &Path,
        loading_stack: &mut Vec<PathBuf>,
    ) -> Result<Policy> {
        if loading_stack.len() >= MAX_POLICY_EXTENDS_DEPTH {
            return Err(crate::TlsError::ConfigError {
                message: format!(
                    "Policy extends depth exceeds maximum of {} documents",
                    MAX_POLICY_EXTENDS_DEPTH
                ),
            });
        }

        let stack_path = policy_path
            .canonicalize()
            .unwrap_or_else(|_| policy_path.to_path_buf());
        if loading_stack.contains(&stack_path) {
            let mut cycle = loading_stack
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>();
            cycle.push(stack_path.display().to_string());
            return Err(crate::TlsError::ConfigError {
                message: format!("Policy extends cycle detected: {}", cycle.join(" -> ")),
            });
        }

        loading_stack.push(stack_path);
        let content = self.source.read_to_string(policy_path)?;
        let mut policy = self.parse_policy_document(&content)?;

        // Handle inheritance (extends)
        if let Some(ref extends_path) = policy.extends.clone() {
            let parent_path = self.resolve_path(policy_path, extends_path)?;
            let base_policy = self.load_with_stack(&parent_path, loading_stack)?;
            policy = self.merge_policies(base_policy, policy)?;
        }
        loading_stack.pop();

        self.normalize_policy_values(&mut policy);

        // Validate the policy
        self.validate(&policy)?;

        Ok(policy)
    }

    /// Load policy from YAML string
    pub fn load_from_string(yaml_content: &str) -> Result<Policy> {
        let loader = PolicyLoader::from_source(".", &NoopPolicyDocumentSource);
        let mut policy = loader.parse_policy_document(yaml_content)?;
        loader.normalize_policy_values(&mut policy);
        loader.validate(&policy)?;

        Ok(policy)
    }

    fn parse_policy_document(&self, content: &str) -> Result<Policy> {
        // Parse the YAML into a generic value first
        let yaml_value: serde_json::Value =
            serde_saphyr::from_str(content).map_err(|e| crate::TlsError::ParseError {
                message: format!("Failed to parse YAML: {}", e),
            })?;

        // Check if the policy is wrapped under a "policy" key
        let policy_value = if let Some(policy_obj) = yaml_value.get("policy") {
            // A key beside the `policy:` wrapper (e.g. `exceptions:` written
            // at the top level) would otherwise be dropped without notice.
            if let Some(stray) = yaml_value
                .as_object()
                .and_then(|document| document.keys().find(|key| *key != "policy"))
            {
                return Err(crate::TlsError::ParseError {
                    message: format!(
                        "Failed to parse policy YAML: unknown top-level field `{stray}` next to `policy`; move it under `policy:`"
                    ),
                });
            }
            policy_obj.clone()
        } else {
            // If no "policy" key, assume the entire content is the policy
            yaml_value
        };

        // Deserialize the policy
        serde_json::from_value(policy_value).map_err(|e| crate::TlsError::ParseError {
            message: format!("Failed to parse policy YAML: {}", e),
        })
    }

    /// Resolve a path relative to the current policy file
    fn resolve_path(&self, current_file: &Path, relative_path: &str) -> Result<PathBuf> {
        let base_dir = if let Some(parent) = current_file.parent() {
            parent
        } else {
            self.base_path.as_path()
        };

        sanitize_path(relative_path, base_dir).map_err(|e| crate::TlsError::ConfigError {
            message: format!("Invalid policy extends path '{}': {}", relative_path, e),
        })
    }

    /// Merge two policies (child overrides parent)
    fn merge_policies(&self, mut base: Policy, override_policy: Policy) -> Result<Policy> {
        // Override policy takes precedence for most fields
        let merged = Policy {
            name: override_policy.name,
            version: override_policy.version,
            description: override_policy.description.or(base.description),
            organization: override_policy.organization.or(base.organization),
            effective_date: override_policy.effective_date.or(base.effective_date),
            extends: None, // Don't keep extends chain

            // Override policy rules take precedence
            protocols: override_policy.protocols.or(base.protocols),
            ciphers: override_policy.ciphers.or(base.ciphers),
            certificates: override_policy.certificates.or(base.certificates),
            vulnerabilities: override_policy.vulnerabilities.or(base.vulnerabilities),
            rating: override_policy.rating.or(base.rating),
            compliance: override_policy.compliance.or(base.compliance),

            // Merge exceptions (both apply)
            exceptions: {
                base.exceptions.extend(override_policy.exceptions);
                base.exceptions
            },
        };

        Ok(merged)
    }

    fn normalize_policy_values(&self, policy: &mut Policy) {
        if let Some(ref mut cipher_policy) = policy.ciphers
            && let Some(ref mut min_strength) = cipher_policy.min_strength
        {
            *min_strength = min_strength.trim().to_ascii_uppercase();
        }

        if let Some(ref mut rating_policy) = policy.rating
            && let Some(ref mut min_grade) = rating_policy.min_grade
        {
            *min_grade = min_grade.trim().to_ascii_uppercase();
        }
    }

    /// Validate policy structure and values
    #[cfg_attr(coverage_nightly, inline(never))]
    fn validate(&self, policy: &Policy) -> Result<()> {
        // Validate name and version are not empty
        if policy.name.trim().is_empty() {
            return Err(crate::TlsError::ConfigError {
                message: "Policy name cannot be empty".to_string(),
            });
        }

        if policy.version.trim().is_empty() {
            return Err(crate::TlsError::ConfigError {
                message: "Policy version cannot be empty".to_string(),
            });
        }

        // Validate protocol policy
        if let Some(ref protocol_policy) = policy.protocols {
            if let Some(ref required) = protocol_policy.required {
                Self::validate_protocol_names("required", required)?;
            }

            if let Some(ref prohibited) = protocol_policy.prohibited {
                Self::validate_protocol_names("prohibited", prohibited)?;
            }
        }

        // Validate cipher policy
        if let Some(ref cipher_policy) = policy.ciphers {
            if let Some(ref min_strength) = cipher_policy.min_strength
                && !["LOW", "MEDIUM", "HIGH"].contains(&min_strength.as_str())
            {
                return Err(crate::TlsError::ConfigError {
                    message: format!(
                        "Invalid min_strength: {}. Must be LOW, MEDIUM, or HIGH",
                        min_strength
                    ),
                });
            }

            // Validate regex patterns
            if let Some(ref patterns) = cipher_policy.prohibited_patterns {
                Self::validate_cipher_patterns("prohibited", patterns)?;
            }

            if let Some(ref patterns) = cipher_policy.required_patterns {
                Self::validate_cipher_patterns("required", patterns)?;
            }
        }

        // Validate certificate policy
        if let Some(ref cert_policy) = policy.certificates {
            if let Some(min_key_size) = cert_policy.min_key_size
                && min_key_size < 1024
            {
                return Err(crate::TlsError::ConfigError {
                    message: "min_key_size must be at least 1024".to_string(),
                });
            }

            if let Some(ref algorithms) = cert_policy.prohibited_signature_algorithms {
                Self::validate_non_empty_entries("prohibited signature algorithm", algorithms)?;
            }
        }

        // Validate vulnerability policy
        if let Some(ref vulnerability_policy) = policy.vulnerabilities
            && let Some(ref prohibited) = vulnerability_policy.prohibited
        {
            Self::validate_non_empty_entries("prohibited vulnerability", prohibited)?;
        }

        // Validate rating policy
        if let Some(ref rating_policy) = policy.rating {
            if let Some(ref min_grade) = rating_policy.min_grade {
                let valid_grades = ["A+", "A", "A-", "B", "C", "D", "E", "F", "T", "M"];
                if !valid_grades.contains(&min_grade.as_str()) {
                    return Err(crate::TlsError::ConfigError {
                        message: format!(
                            "Invalid min_grade: {}. Must be one of: {}",
                            min_grade,
                            valid_grades.join(", ")
                        ),
                    });
                }
            }

            if let Some(min_score) = rating_policy.min_score
                && min_score > 100
            {
                return Err(crate::TlsError::ConfigError {
                    message: "min_score must be between 0 and 100".to_string(),
                });
            }
        }

        // Validate exceptions
        for exception in &policy.exceptions {
            if exception.rules.is_empty() {
                return Err(crate::TlsError::ConfigError {
                    message: "Exception rules cannot be empty".to_string(),
                });
            }

            if exception.rules.iter().any(|rule| rule.trim().is_empty()) {
                return Err(crate::TlsError::ConfigError {
                    message: "Exception rules cannot contain empty rule paths".to_string(),
                });
            }

            if exception.reason.trim().is_empty() {
                return Err(crate::TlsError::ConfigError {
                    message: "Exception reason cannot be empty".to_string(),
                });
            }

            if exception.approved_by.trim().is_empty() {
                return Err(crate::TlsError::ConfigError {
                    message: "Exception approved_by cannot be empty".to_string(),
                });
            }

            // Validate date format if expires is set
            if let Some(ref expires) = exception.expires {
                use chrono::NaiveDate;
                NaiveDate::parse_from_str(expires, "%Y-%m-%d").map_err(|e| {
                    crate::TlsError::ConfigError {
                        message: format!(
                            "Invalid exception expiry date '{}': {} (expected YYYY-MM-DD)",
                            expires, e
                        ),
                    }
                })?;
            }
        }

        Ok(())
    }

    fn validate_protocol_names(field: &str, protocols: &[String]) -> Result<()> {
        for protocol in protocols {
            if protocol.trim().is_empty() {
                return Err(crate::TlsError::ConfigError {
                    message: format!("Protocol {} entries cannot be empty", field),
                });
            }

            Protocol::from_str(protocol).map_err(|e| crate::TlsError::ConfigError {
                message: format!("Invalid protocol in {} list: {}", field, e),
            })?;
        }

        Ok(())
    }

    fn validate_cipher_patterns(field: &str, patterns: &[String]) -> Result<()> {
        for pattern in patterns {
            if pattern.trim().is_empty() {
                return Err(crate::TlsError::ConfigError {
                    message: format!("Cipher {} patterns cannot be empty", field),
                });
            }

            Regex::new(pattern).map_err(|e| crate::TlsError::ConfigError {
                message: format!("Invalid {} cipher pattern '{}': {}", field, pattern, e),
            })?;
        }

        Ok(())
    }

    fn validate_non_empty_entries(field: &str, entries: &[String]) -> Result<()> {
        for entry in entries {
            if entry.trim().is_empty() {
                return Err(crate::TlsError::ConfigError {
                    message: format!("Policy {} entries cannot be empty", field),
                });
            }
        }

        Ok(())
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn assert_policy_err(yaml: &str) {
        assert!(PolicyLoader::load_from_string(yaml).is_err());
    }

    fn write_policy(path: &std::path::Path, yaml: &str) {
        std::fs::write(path, yaml).expect("test assertion should succeed");
    }

    #[test]
    fn load_from_string_rejects_unavailable_inheritance_source() {
        let loader = PolicyLoader::from_source(".", &NoopPolicyDocumentSource);
        let error = loader
            .load(Path::new("policy.yaml"))
            .expect_err("loading requires a configured document source");

        assert!(
            error
                .to_string()
                .contains("No policy document source configured")
        );
    }

    #[test]
    fn malformed_policy_shape_is_rejected() {
        let error = PolicyLoader::load_from_string("policy: []\n")
            .expect_err("policy must deserialize from a mapping");

        assert!(error.to_string().contains("Failed to parse policy YAML"));
    }

    #[test]
    fn resolve_path_uses_base_path_when_policy_path_has_no_parent() {
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let loader = PolicyLoader::from_source(directory.path(), &NoopPolicyDocumentSource);

        let resolved = loader
            .resolve_path(Path::new(""), "parent.yaml")
            .expect("a relative parent should resolve against the configured base path");

        assert_eq!(
            resolved,
            directory
                .path()
                .canonicalize()
                .expect("temporary directory should canonicalize")
                .join("parent.yaml")
        );
    }

    #[test]
    fn test_parse_basic_policy() {
        let yaml = r#"
policy:
  name: "Test Policy"
  version: "1.0"
  description: "Test policy"
  protocols:
    required: ["TLSv1.2", "TLSv1.3"]
    prohibited: ["SSLv2", "SSLv3"]
    action: FAIL
"#;

        let result = PolicyLoader::load_from_string(yaml);
        assert!(result.is_ok());

        let policy = result.expect("test assertion should succeed");
        assert_eq!(policy.name, "Test Policy");
        assert_eq!(policy.version, "1.0");
        assert!(policy.protocols.is_some());
    }

    #[test]
    fn misspelled_policy_keys_are_rejected_instead_of_ignored() {
        for (section, entry) in [
            ("ciphers", "require_forward_secrcy: true"),
            ("certificates", "min_keysize: 4096"),
            ("protocols", "prohibit: [\"TLSv1.0\"]"),
            ("vulnerabilities", "max_criticals: 0"),
            ("rating", "minimum_grade: A"),
        ] {
            let yaml = format!(
                "policy:\n  name: Test\n  version: \"1\"\n  {section}:\n    {entry}\n    action: FAIL\n"
            );
            let error = PolicyLoader::load_from_string(&yaml)
                .expect_err("an unknown rule key must not be silently ignored");
            assert!(error.to_string().contains("unknown field"), "{error}");
        }

        let error = PolicyLoader::load_from_string(
            "policy:\n  name: Test\n  version: \"1\"\n  protocol:\n    prohibited: [SSLv3]\n    action: FAIL\n",
        )
        .expect_err("a misspelled section must not be silently ignored");
        assert!(error.to_string().contains("unknown field"), "{error}");

        let error = PolicyLoader::load_from_string(
            "policy:\n  name: Test\n  version: \"1\"\n  exceptions:\n    - rules: [protocols.prohibited]\n      reason: r\n      approved_by: a\n      domian: example.com\n",
        )
        .expect_err("a misspelled exception key must not widen the exception");
        assert!(error.to_string().contains("unknown field"), "{error}");
    }

    #[test]
    fn keys_beside_the_policy_wrapper_are_rejected() {
        let error = PolicyLoader::load_from_string(
            "policy:\n  name: Test\n  version: \"1\"\nprotocols:\n  prohibited: [SSLv3]\n  action: FAIL\n",
        )
        .expect_err("a rule outside `policy:` must not be dropped");
        assert!(error.to_string().contains("`protocols`"), "{error}");
    }

    #[test]
    fn test_validate_min_strength() {
        let yaml = r#"
policy:
  name: "Test Policy"
  version: "1.0"
  ciphers:
    min_strength: "INVALID"
    action: FAIL
"#;

        assert_policy_err(yaml);
    }

    #[test]
    fn test_invalid_protocol_names_are_rejected() {
        for (field, value) in [
            ("required", "TLSv1.4"),
            ("prohibited", "not-a-protocol"),
            ("prohibited", "   "),
        ] {
            let yaml = format!(
                r#"
policy:
  name: "Test Policy"
  version: "1.0"
  protocols:
    {field}: ["{value}"]
    action: FAIL
"#
            );

            assert_policy_err(&yaml);
        }
    }

    #[test]
    fn test_min_strength_is_normalized_before_evaluation() {
        let yaml = r#"
policy:
  name: "Test Policy"
  version: "1.0"
  ciphers:
    min_strength: " high "
    action: FAIL
"#;

        let policy = PolicyLoader::load_from_string(yaml).expect("policy should parse");
        assert_eq!(
            policy
                .ciphers
                .expect("cipher policy")
                .min_strength
                .expect("min strength"),
            "HIGH"
        );
    }

    #[test]
    fn test_validate_regex_patterns() {
        let yaml = r#"
policy:
  name: "Test Policy"
  version: "1.0"
  ciphers:
    prohibited_patterns:
      - ".*_RC4_.*"
      - "[invalid regex"
    action: FAIL
"#;

        assert_policy_err(yaml);
    }

    #[test]
    fn test_blank_policy_list_values_are_rejected() {
        for (section, field, value) in [
            ("ciphers", "required_patterns", ""),
            ("ciphers", "prohibited_patterns", "   "),
            ("certificates", "prohibited_signature_algorithms", ""),
            ("vulnerabilities", "prohibited", "   "),
        ] {
            let yaml = format!(
                r#"
policy:
  name: "Test Policy"
  version: "1.0"
  {section}:
    {field}: ["{value}"]
    action: FAIL
"#
            );

            assert_policy_err(&yaml);
        }
    }

    #[test]
    fn test_validate_exception_dates() {
        let yaml = r#"
policy:
  name: "Test Policy"
  version: "1.0"
  exceptions:
    - domain: "example.com"
      rules: ["protocols.prohibited"]
      reason: "Test"
      expires: "invalid-date"
      approved_by: "Admin"
"#;

        assert_policy_err(yaml);
    }

    #[test]
    fn valid_certificate_entries_and_exception_dates_pass_validation() {
        let yaml = r#"
policy:
  name: "Test Policy"
  version: "1.0"
  certificates:
    prohibited_signature_algorithms: ["MD5"]
    action: FAIL
  exceptions:
    - domain: "example.com"
      rules: ["protocols.prohibited"]
      reason: "Approved test exception"
      expires: "2030-01-01"
      approved_by: "Admin"
"#;

        PolicyLoader::load_from_string(yaml)
            .expect("valid policy entries and exception expiry should pass validation");
    }

    #[test]
    fn optional_certificate_rules_and_exception_expiry_may_be_omitted() {
        let yaml = r#"
policy:
  name: "Test Policy"
  version: "1.0"
  certificates:
    min_key_size: 2048
    action: FAIL
  exceptions:
    - domain: "example.com"
      rules: ["protocols.prohibited"]
      reason: "Approved test exception"
      approved_by: "Admin"
"#;

        let policy = PolicyLoader::load_from_string(yaml)
            .expect("optional certificate algorithms and expiry may be omitted");
        assert!(
            policy
                .certificates
                .expect("certificate policy should be present")
                .prohibited_signature_algorithms
                .is_none()
        );
        assert!(policy.exceptions[0].expires.is_none());
    }

    #[test]
    fn invalid_certificate_grade_and_exception_approver_are_rejected() {
        for (yaml, expected) in [
            (
                "policy:\n  name: Test\n  version: '1.0'\n  certificates:\n    min_key_size: 512\n    action: FAIL\n",
                "min_key_size must be at least 1024",
            ),
            (
                "policy:\n  name: Test\n  version: '1.0'\n  rating:\n    min_grade: Z\n    action: FAIL\n",
                "Invalid min_grade",
            ),
            (
                "policy:\n  name: Test\n  version: '1.0'\n  exceptions:\n    - rules: ['protocols.prohibited']\n      reason: approved exception\n      approved_by: '   '\n",
                "Exception approved_by cannot be empty",
            ),
        ] {
            let error = PolicyLoader::load_from_string(yaml)
                .expect_err("invalid policy values should fail validation");
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[test]
    fn test_blank_policy_identity_fields_are_invalid() {
        for (name, version) in [("", "1.0"), ("   ", "1.0"), ("Test Policy", "   ")] {
            let yaml = format!(
                r#"
policy:
  name: "{name}"
  version: "{version}"
"#
            );

            assert_policy_err(&yaml);
        }
    }

    #[test]
    fn test_whitespace_only_exception_audit_fields_are_invalid() {
        let yaml = r#"
policy:
  name: "Test Policy"
  version: "1.0"
  exceptions:
    - domain: "example.com"
      rules: ["protocols.prohibited"]
      reason: "   "
      approved_by: "   "
"#;

        let result = PolicyLoader::load_from_string(yaml);
        assert!(result.is_err());
    }

    #[test]
    fn test_empty_exception_rules_are_invalid() {
        let yaml = r#"
policy:
  name: "Test Policy"
  version: "1.0"
  exceptions:
    - domain: "example.com"
      rules: []
      reason: "Test"
      approved_by: "Admin"
"#;

        let result = PolicyLoader::load_from_string(yaml);
        assert!(result.is_err());
    }

    #[test]
    fn test_whitespace_only_exception_rules_are_invalid() {
        let yaml = r#"
policy:
  name: "Test Policy"
  version: "1.0"
  exceptions:
    - domain: "example.com"
      rules: ["   "]
      reason: "Test"
      approved_by: "Admin"
"#;

        let result = PolicyLoader::load_from_string(yaml);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_without_policy_wrapper() {
        // Test that parsing without the "policy:" wrapper also works
        let yaml = r#"
name: "Test Policy"
version: "1.0"
description: "Test policy without wrapper"
protocols:
  required: ["TLSv1.2", "TLSv1.3"]
  prohibited: ["SSLv2", "SSLv3"]
  action: FAIL
"#;

        let result = PolicyLoader::load_from_string(yaml);
        assert!(result.is_ok());

        let policy = result.expect("test assertion should succeed");
        assert_eq!(policy.name, "Test Policy");
        assert_eq!(policy.version, "1.0");
        assert!(policy.protocols.is_some());
    }

    #[test]
    fn test_validate_rating_min_score_too_high() {
        let yaml = r#"
policy:
  name: "Test Policy"
  version: "1.0"
  rating:
    min_score: 101
    action: FAIL
"#;

        let result = PolicyLoader::load_from_string(yaml);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_rating_min_grade_valid() {
        let yaml = r#"
policy:
  name: "Test Policy"
  version: "1.0"
  rating:
    min_grade: "A-"
    action: FAIL
"#;

        let result = PolicyLoader::load_from_string(yaml);
        assert!(result.is_ok());
        let policy = result.expect("test assertion should succeed");
        assert!(policy.rating.is_some());
    }

    #[test]
    fn test_rating_min_grade_is_normalized() {
        let yaml = r#"
policy:
  name: "Test Policy"
  version: "1.0"
  rating:
    min_grade: " a- "
    action: FAIL
"#;

        let policy = PolicyLoader::load_from_string(yaml).expect("policy should parse");
        assert_eq!(
            policy
                .rating
                .expect("rating policy")
                .min_grade
                .expect("min grade"),
            "A-"
        );
    }

    #[test]
    fn test_extends_loads_same_directory_policy() {
        let temp_dir = tempfile::tempdir().expect("test assertion should succeed");
        let base_path = temp_dir.path().join("base.yaml");
        let child_path = temp_dir.path().join("child.yaml");

        write_policy(
            &base_path,
            r#"
policy:
  name: "Base Policy"
  version: "1.0"
  protocols:
    required: ["TLSv1.2"]
    action: FAIL
"#,
        );
        write_policy(
            &child_path,
            r#"
policy:
  name: "Child Policy"
  version: "1.0"
  extends: "base.yaml"
"#,
        );

        let source = crate::policy::source::FilesystemPolicySource;
        let policy = PolicyLoader::from_source(temp_dir.path(), &source)
            .load(&child_path)
            .expect("same-directory extends should load");

        assert_eq!(policy.name, "Child Policy");
        assert!(policy.protocols.is_some());
    }

    #[test]
    fn test_extends_rejects_path_traversal() {
        let temp_dir = tempfile::tempdir().expect("test assertion should succeed");
        let policy_dir = temp_dir.path().join("policies");
        std::fs::create_dir(&policy_dir).expect("test assertion should succeed");
        let outside_path = temp_dir.path().join("outside.yaml");
        let child_path = policy_dir.join("child.yaml");

        write_policy(
            &outside_path,
            r#"
policy:
  name: "Outside Policy"
  version: "1.0"
"#,
        );
        write_policy(
            &child_path,
            r#"
policy:
  name: "Child Policy"
  version: "1.0"
  extends: "../outside.yaml"
"#,
        );

        let source = crate::policy::source::FilesystemPolicySource;
        let err = PolicyLoader::from_source(&policy_dir, &source)
            .load(&child_path)
            .expect_err("traversal extends should fail");

        assert!(err.to_string().contains("Invalid policy extends path"));
    }

    #[test]
    fn test_extends_rejects_cycles() {
        let temp_dir = tempfile::tempdir().expect("test assertion should succeed");
        let policy_a = temp_dir.path().join("a.yaml");
        let policy_b = temp_dir.path().join("b.yaml");

        write_policy(
            &policy_a,
            r#"
policy:
  name: "Policy A"
  version: "1.0"
  extends: "b.yaml"
"#,
        );
        write_policy(
            &policy_b,
            r#"
policy:
  name: "Policy B"
  version: "1.0"
  extends: "a.yaml"
"#,
        );

        let source = crate::policy::source::FilesystemPolicySource;
        let err = PolicyLoader::from_source(temp_dir.path(), &source)
            .load(&policy_a)
            .expect_err("cyclic policy inheritance should fail");

        assert!(err.to_string().contains("Policy extends cycle detected"));
    }

    #[test]
    fn test_extends_rejects_excessive_depth() {
        let temp_dir = tempfile::tempdir().expect("test assertion should succeed");

        for i in 0..=MAX_POLICY_EXTENDS_DEPTH {
            let extends = if i < MAX_POLICY_EXTENDS_DEPTH {
                format!(r#"  extends: "policy-{}.yaml""#, i + 1)
            } else {
                String::new()
            };
            write_policy(
                &temp_dir.path().join(format!("policy-{i}.yaml")),
                &format!(
                    r#"
policy:
  name: "Policy {i}"
  version: "1.0"
{extends}
"#
                ),
            );
        }

        let source = crate::policy::source::FilesystemPolicySource;
        let err = PolicyLoader::from_source(temp_dir.path(), &source)
            .load(&temp_dir.path().join("policy-0.yaml"))
            .expect_err("excessive policy inheritance should fail");

        assert!(err.to_string().contains("extends depth exceeds maximum"));
    }

    #[test]
    fn production_example_required_cipher_patterns_match_gcm_suites() {
        use std::path::PathBuf;

        let policy_path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/policies/production.yaml");
        let source = crate::policy::source::FilesystemPolicySource;
        let policy = PolicyLoader::from_source(".", &source)
            .load(&policy_path)
            .expect("production example policy should load");
        let patterns = policy
            .ciphers
            .and_then(|ciphers| ciphers.required_patterns)
            .expect("production example should declare required cipher patterns");

        for pattern in patterns {
            let re = regex::RegexBuilder::new(&pattern)
                .case_insensitive(true)
                .build()
                .expect("required pattern should compile");
            for suite in [
                "TLS_AES_128_GCM_SHA256",
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            ] {
                assert!(re.is_match(suite), "{pattern} should match {suite}");
            }
        }
    }

    #[test]
    fn test_load_example_policy_file() {
        // Test loading an actual example policy file
        use std::path::PathBuf;

        let policy_path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/policies/base-security.yaml");

        if policy_path.exists() {
            let source = crate::policy::source::FilesystemPolicySource;
            let loader = PolicyLoader::from_source(".", &source);
            let result = loader.load(&policy_path);

            match &result {
                Ok(policy) => {
                    assert_eq!(policy.name, "Base Security Policy");
                    assert_eq!(policy.version, "1.0");
                    assert!(policy.protocols.is_some());
                    assert!(policy.ciphers.is_some());
                    assert!(policy.certificates.is_some());
                }
                Err(e) => panic!("Failed to load example policy: {:?}", e),
            }
        }
    }
}
