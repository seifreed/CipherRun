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

    /// The document an `extends` reference in `current_file` names. Files
    /// resolve it as a path relative to the extending file's directory
    /// (`base_dir` when it has none), never outside it.
    fn resolve_extends(
        &self,
        current_file: &Path,
        reference: &str,
        base_dir: &Path,
    ) -> Result<PathBuf> {
        let dir = current_file.parent().unwrap_or(base_dir);
        sanitize_path(reference, dir).map_err(|e| crate::TlsError::ConfigError {
            message: format!("Invalid policy extends path '{}': {}", reference, e),
        })
    }

    /// The key that identifies a document in `extends` cycle detection and
    /// in its error message.
    fn document_identity(&self, path: &Path) -> PathBuf {
        path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
    }

    /// How error messages name the document at `path`. Files give their
    /// path; a source serving remote clients names documents without
    /// revealing where they are stored.
    fn display_name(&self, path: &Path) -> String {
        format!("policy file '{}'", path.display())
    }
}

/// One document of an `extends` chain, as written (before merging).
struct ChainDocument {
    name: String,
    value: serde_json::Value,
}

/// Whether `value` has the field or element `path` points at.
fn value_has_path(value: &serde_json::Value, path: &serde_path_to_error::Path) -> bool {
    use serde_path_to_error::Segment;
    let mut current = value;
    for segment in path.iter() {
        let next = match segment {
            Segment::Map { key } => current.get(key.as_str()),
            Segment::Seq { index } => current.get(*index),
            // An externally tagged variant is keyed by its name; a unit
            // variant is the value itself.
            Segment::Enum { variant } => current.get(variant.as_str()).or(Some(current)),
            // A key that could not be read: nothing further to follow.
            Segment::Unknown => Some(current),
        };
        match next {
            Some(next) => current = next,
            None => return false,
        }
    }
    true
}

/// Prefix a validation error with the policy it belongs to.
fn in_policy(name: &str, error: crate::TlsError) -> crate::TlsError {
    match error {
        crate::TlsError::ConfigError { message } => crate::TlsError::ConfigError {
            message: format!("Invalid {name}: {message}"),
        },
        other => other,
    }
}

struct NoopPolicyDocumentSource;

impl PolicyDocumentSource for NoopPolicyDocumentSource {
    fn read_to_string(&self, _path: &Path) -> Result<String> {
        Err(crate::TlsError::ConfigError {
            message: "No policy document source configured for this loader".to_string(),
        })
    }
}

/// A YAML value's kind, as error messages name it.
fn json_kind(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "nothing",
        serde_json::Value::Bool(_) => "a boolean",
        serde_json::Value::Number(_) => "a number",
        serde_json::Value::String(_) => "a string",
        serde_json::Value::Array(_) => "a list",
        serde_json::Value::Object(_) => "a mapping",
    }
}

/// Merge a child policy document over its parent's (`extends`).
///
/// Like Helm values and Kubernetes strategic merge patch: mappings merge
/// field by field (child fields override, fields the child leaves out are
/// inherited), lists and scalars in the child replace the parent's whole
/// value, and an explicit `null` clears the inherited value. `exceptions` is
/// the one list that accumulates: the parent's waivers still apply and the
/// child's are added after them.
fn merge_policy_documents(
    parent: serde_json::Value,
    mut child: serde_json::Value,
) -> serde_json::Value {
    let child_exceptions = child
        .as_object_mut()
        .and_then(|document| document.remove("exceptions"));
    let mut merged = merge_values(parent, child);
    // The child is a mapping whenever it has `exceptions`, so the merge is too.
    if let (Some(child_exceptions), Some(document)) = (child_exceptions, merged.as_object_mut()) {
        let exceptions = match (document.remove("exceptions"), child_exceptions) {
            (Some(serde_json::Value::Array(mut inherited)), serde_json::Value::Array(added)) => {
                inherited.extend(added);
                serde_json::Value::Array(inherited)
            }
            (_, replacement) => replacement,
        };
        document.insert("exceptions".to_string(), exceptions);
    }
    merged
}

fn merge_values(parent: serde_json::Value, child: serde_json::Value) -> serde_json::Value {
    match (parent, child) {
        (serde_json::Value::Object(mut parent), serde_json::Value::Object(child)) => {
            for (key, value) in child {
                let merged = match parent.remove(&key) {
                    Some(inherited) => merge_values(inherited, value),
                    None => value,
                };
                parent.insert(key, merged);
            }
            serde_json::Value::Object(parent)
        }
        (_, child) => child,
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
        let mut chain = Vec::new();
        let document = self.load_document_with_stack(policy_path, loading_stack, &mut chain)?;
        let name = self.source.display_name(policy_path);
        let mut policy = Self::typed_policy(document)
            .map_err(|(path, reason)| Self::typed_policy_error(&name, &chain, &path, &reason))?;
        // The inheritance chain is resolved; the merged policy has no parent.
        policy.extends = None;

        self.normalize_policy_values(&mut policy);

        // Validate the policy
        self.validate(&policy)
            .map_err(|error| in_policy(&name, error))?;

        Ok(policy)
    }

    /// A typed-policy error of the merged document at `field`. With
    /// `extends`, the field is attributed to the most derived document that
    /// sets it, the one whose value the merge kept.
    fn typed_policy_error(
        name: &str,
        chain: &[ChainDocument],
        field: &serde_path_to_error::Path,
        reason: &str,
    ) -> crate::TlsError {
        let named_field = field.iter().next().is_some();
        let location = if named_field {
            format!("field `{field}`: ")
        } else {
            String::new()
        };
        // `chain[0]` is the policy being loaded, already named.
        let set_in = chain
            .iter()
            .position(|document| named_field && value_has_path(&document.value, field));
        let origin = match set_in {
            _ if chain.len() < 2 => String::new(),
            Some(0) => String::new(),
            Some(index) => format!(" (set in {})", chain[index].name),
            None => {
                let names = chain[1..]
                    .iter()
                    .map(|document| document.name.as_str())
                    .collect::<Vec<_>>();
                format!(" (merged with {})", names.join(", "))
            }
        };
        crate::TlsError::ParseError {
            message: format!("Failed to parse {name}: {location}{reason}{origin}"),
        }
    }

    /// The policy document at `policy_path`, merged over the documents it
    /// extends, before it is typed.
    fn load_document_with_stack(
        &self,
        policy_path: &Path,
        loading_stack: &mut Vec<PathBuf>,
        chain: &mut Vec<ChainDocument>,
    ) -> Result<serde_json::Value> {
        if loading_stack.len() >= MAX_POLICY_EXTENDS_DEPTH {
            return Err(crate::TlsError::ConfigError {
                message: format!(
                    "Policy extends depth exceeds maximum of {} documents",
                    MAX_POLICY_EXTENDS_DEPTH
                ),
            });
        }

        let stack_path = self.source.document_identity(policy_path);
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
        let name = self.source.display_name(policy_path);
        let parse_error = |reason: String| crate::TlsError::ParseError {
            message: format!("Failed to parse {name}: {reason}"),
        };
        let mut document = Self::parse_policy_value(&content)
            .map_err(|reason| parse_error(reason.replace("<input>", &name)))?;
        let extends = Self::extends_of(&document).map_err(parse_error)?;
        chain.push(ChainDocument {
            name,
            value: document.clone(),
        });

        // Handle inheritance (extends): the child document is deep-merged
        // over its parent before the policy is typed, so a child that sets
        // one field of a section keeps the parent's other fields there.
        if let Some(extends_path) = extends {
            let parent_path = self.resolve_path(policy_path, &extends_path)?;
            let parent = self.load_document_with_stack(&parent_path, loading_stack, chain)?;
            document = merge_policy_documents(parent, document);
        }
        loading_stack.pop();

        Ok(document)
    }

    /// The `extends` reference of a policy document, if it names one.
    fn extends_of(document: &serde_json::Value) -> std::result::Result<Option<String>, String> {
        match document.get("extends") {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(serde_json::Value::String(reference)) => Ok(Some(reference.clone())),
            Some(other) => Err(format!(
                "`extends` must name one policy, found {}",
                json_kind(other)
            )),
        }
    }

    /// Load policy from YAML string
    pub fn load_from_string(yaml_content: &str) -> Result<Policy> {
        let loader = PolicyLoader::from_source(".", &NoopPolicyDocumentSource);
        let document = Self::parse_policy_value(yaml_content).map_err(|reason| {
            crate::TlsError::ParseError {
                message: format!("Failed to parse policy YAML: {reason}"),
            }
        })?;
        let mut policy = Self::typed_policy(document).map_err(|(path, reason)| {
            Self::typed_policy_error("policy YAML", &[], &path, &reason)
        })?;
        loader.normalize_policy_values(&mut policy);
        loader.validate(&policy)?;

        Ok(policy)
    }

    /// Parse a policy document into an untyped mapping, unwrapping
    /// `policy:`. The error is the reason alone; callers name the document.
    fn parse_policy_value(content: &str) -> std::result::Result<serde_json::Value, String> {
        // Parse the YAML into a generic value first
        let yaml_value: serde_json::Value =
            serde_saphyr::from_str(content).map_err(|e| e.to_string())?;

        // Check if the policy is wrapped under a "policy" key
        let policy_value = if let Some(policy_obj) = yaml_value.get("policy") {
            // A key beside the `policy:` wrapper (e.g. `exceptions:` written
            // at the top level) would otherwise be dropped without notice.
            if let Some(stray) = yaml_value
                .as_object()
                .and_then(|document| document.keys().find(|key| *key != "policy"))
            {
                return Err(format!(
                    "unknown top-level field `{stray}` next to `policy`; move it under `policy:`"
                ));
            }
            policy_obj.clone()
        } else {
            // If no "policy" key, assume the entire content is the policy
            yaml_value
        };

        match policy_value {
            serde_json::Value::Object(_) => Ok(policy_value),
            serde_json::Value::Null => Err(
                "the document is empty; a policy needs at least `name` and `version`".to_string(),
            ),
            other => Err(format!(
                "expected a mapping of policy fields, found {}",
                json_kind(&other)
            )),
        }
    }

    /// Type a merged policy document. The error names the field it is about.
    fn typed_policy(
        policy_value: serde_json::Value,
    ) -> std::result::Result<Policy, (serde_path_to_error::Path, String)> {
        serde_path_to_error::deserialize(policy_value).map_err(|error| {
            let path = error.path().clone();
            (path, error.into_inner().to_string())
        })
    }

    /// Resolve a path relative to the current policy file
    fn resolve_path(&self, current_file: &Path, relative_path: &str) -> Result<PathBuf> {
        self.source
            .resolve_extends(current_file, relative_path, &self.base_path)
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
    use crate::policy::PolicyAction;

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

    fn load_child(base: &str, child: &str) -> Result<Policy> {
        let temp_dir = tempfile::tempdir().expect("test assertion should succeed");
        write_policy(&temp_dir.path().join("base.yaml"), base);
        let child_path = temp_dir.path().join("child.yaml");
        write_policy(&child_path, child);
        let source = crate::policy::source::FilesystemPolicySource;
        PolicyLoader::from_source(temp_dir.path(), &source).load(&child_path)
    }

    const BASE_WITH_CERTIFICATE_RULES: &str = r#"
policy:
  name: "Base Policy"
  version: "1.0"
  description: "Organisation baseline"
  protocols:
    prohibited: ["SSLv3", "TLSv1.0", "TLSv1.1"]
    action: FAIL
  certificates:
    min_key_size: 2048
    require_valid_trust_chain: true
    require_san: true
    action: FAIL
  exceptions:
    - domain: "legacy.example.com"
      rules: ["protocols.prohibited"]
      reason: "Migration"
      approved_by: "CISO"
"#;

    #[test]
    fn test_extends_merges_sections_field_by_field() {
        // Overriding one certificate field must keep the parent's other
        // certificate rules: a section-level replace dropped the trust-chain
        // requirement and silently weakened the gate.
        let policy = load_child(
            BASE_WITH_CERTIFICATE_RULES,
            r#"
policy:
  name: "Child Policy"
  version: "2.0"
  extends: "base.yaml"
  certificates:
    min_key_size: 4096
    action: WARN
"#,
        )
        .expect("child policy should load");

        assert_eq!(policy.name, "Child Policy");
        assert_eq!(policy.version, "2.0");
        assert_eq!(policy.description.as_deref(), Some("Organisation baseline"));
        assert_eq!(policy.extends, None);
        let certificates = policy.certificates.expect("certificate policy");
        assert_eq!(certificates.min_key_size, Some(4096));
        assert_eq!(certificates.require_valid_trust_chain, Some(true));
        assert_eq!(certificates.require_san, Some(true));
        assert_eq!(certificates.action, PolicyAction::Warn);

        // A child may leave out a section's action and inherit it too.
        let policy = load_child(
            BASE_WITH_CERTIFICATE_RULES,
            r#"
policy:
  extends: "base.yaml"
  certificates:
    min_key_size: 3072
"#,
        )
        .expect("partial child section should inherit the action");
        assert_eq!(policy.name, "Base Policy");
        let certificates = policy.certificates.expect("certificate policy");
        assert_eq!(certificates.min_key_size, Some(3072));
        assert_eq!(certificates.require_valid_trust_chain, Some(true));
        assert_eq!(certificates.action, PolicyAction::Fail);
    }

    #[test]
    fn test_extends_replaces_lists_and_clears_null_fields() {
        let policy = load_child(
            BASE_WITH_CERTIFICATE_RULES,
            r#"
policy:
  name: "Child Policy"
  version: "1.0"
  extends: "base.yaml"
  protocols:
    prohibited: ["SSLv3"]
  certificates:
    require_san: null
"#,
        )
        .expect("child policy should load");

        let protocols = policy.protocols.expect("protocol policy");
        assert_eq!(protocols.prohibited, Some(vec!["SSLv3".to_string()]));
        assert_eq!(protocols.action, PolicyAction::Fail);
        let certificates = policy.certificates.expect("certificate policy");
        assert_eq!(certificates.require_san, None);
        assert_eq!(certificates.min_key_size, Some(2048));
        // The parent's waiver is inherited unchanged.
        assert_eq!(policy.exceptions.len(), 1);
    }

    #[test]
    fn test_extends_accumulates_exceptions() {
        let child_exception = r#"
  exceptions:
    - domain: "new.example.com"
      rules: ["certificates.require_san"]
      reason: "Vendor appliance"
      approved_by: "CISO"
"#;
        let policy = load_child(
            BASE_WITH_CERTIFICATE_RULES,
            &format!(
                "policy:\n  name: \"Child\"\n  version: \"1.0\"\n  extends: \"base.yaml\"\n{child_exception}"
            ),
        )
        .expect("child policy should load");
        let domains: Vec<_> = policy
            .exceptions
            .iter()
            .map(|exception| exception.domain.as_deref())
            .collect();
        assert_eq!(
            domains,
            vec![Some("legacy.example.com"), Some("new.example.com")]
        );

        // A parent without exceptions takes the child's as they are.
        let policy = load_child(
            "policy:\n  name: \"Base\"\n  version: \"1.0\"\n",
            &format!(
                "policy:\n  name: \"Child\"\n  version: \"1.0\"\n  extends: \"base.yaml\"\n{child_exception}"
            ),
        )
        .expect("child policy should load");
        assert_eq!(policy.exceptions.len(), 1);
        assert_eq!(
            policy.exceptions[0].domain.as_deref(),
            Some("new.example.com")
        );
    }

    #[test]
    fn test_extends_rejects_unknown_merged_keys_and_non_string_extends() {
        let err = load_child(
            BASE_WITH_CERTIFICATE_RULES,
            r#"
policy:
  extends: "base.yaml"
  certificates:
    min_keysize: 4096
"#,
        )
        .expect_err("a misspelled child key must still be rejected");
        assert!(err.to_string().contains("min_keysize"), "{err}");

        let err = load_child(
            BASE_WITH_CERTIFICATE_RULES,
            "policy:\n  name: \"Child\"\n  version: \"1.0\"\n  extends: 5\n",
        )
        .expect_err("a non-string extends must be rejected");
        assert!(
            err.to_string()
                .contains("`extends` must name one policy, found a number"),
            "{err}"
        );
        assert!(err.to_string().contains("child.yaml"), "{err}");
    }

    #[test]
    fn errors_name_the_policy_file_and_where_the_problem_is() {
        let temp_dir = tempfile::tempdir().expect("temp dir");
        let source = crate::policy::source::FilesystemPolicySource;
        let load = |file: &str, yaml: &str| {
            let path = temp_dir.path().join(file);
            write_policy(&path, yaml);
            PolicyLoader::from_source(temp_dir.path(), &source)
                .load(&path)
                .expect_err("policy should be rejected")
                .to_string()
        };
        let name = |file: &str| format!("policy file '{}'", temp_dir.path().join(file).display());

        // An empty file used to report "expected struct ExtendsField".
        for empty in ["", "# only a comment\n", "policy:\n"] {
            let err = load("empty.yaml", empty);
            assert!(err.contains(&name("empty.yaml")), "{err}");
            assert!(err.contains("the document is empty"), "{err}");
            assert!(!err.contains("ExtendsField"), "{err}");
        }

        let err = load("syntax.yaml", "name: [\n");
        assert!(err.contains(&name("syntax.yaml")), "{err}");
        assert!(err.contains("line 1 column 7"), "{err}");
        assert!(!err.contains("<input>"), "{err}");

        let err = load("list.yaml", "- TLS1.2\n");
        assert!(err.contains("found a list"), "{err}");

        // A key the child itself misspells: the field path, no "set in".
        let err = load(
            "own.yaml",
            "name: a\nversion: \"1\"\nprotocols:\n  prohibitd: []\n",
        );
        assert!(err.contains(&name("own.yaml")), "{err}");
        assert!(err.contains("field `protocols.prohibitd`"), "{err}");
        assert!(!err.contains("set in"), "{err}");

        // A problem in a parent: the child loaded, the parent that sets it.
        write_policy(
            &temp_dir.path().join("base.yaml"),
            "exceptions:\n  - domain: a\n    rules: [x]\n    reason: r\n    approved_by: b\n    bogus: 1\n",
        );
        let err = load(
            "child.yaml",
            "extends: base.yaml\nname: c\nversion: \"1\"\n",
        );
        assert!(
            err.starts_with(&format!(
                "Parse error: Failed to parse {}",
                name("child.yaml")
            )),
            "{err}"
        );
        assert!(err.contains("field `exceptions[0].bogus`"), "{err}");
        // `extends` resolves to the canonical path of the parent.
        assert!(err.contains("(set in policy file '"), "{err}");
        assert!(err.contains("base.yaml')"), "{err}");

        // A field no document sets: the documents it was merged with.
        write_policy(&temp_dir.path().join("base.yaml"), "name: b\n");
        let err = load("child.yaml", "extends: base.yaml\n");
        assert!(err.contains("missing field `version`"), "{err}");
        assert!(err.contains("(merged with policy file '"), "{err}");

        // A parent that is empty is named itself.
        write_policy(&temp_dir.path().join("base.yaml"), "");
        let err = load(
            "child.yaml",
            "extends: base.yaml\nname: c\nversion: \"1\"\n",
        );
        assert!(err.contains("base.yaml': the document is empty"), "{err}");

        // Validation errors name the policy too.
        let err = load(
            "invalid.yaml",
            "name: a\nversion: \"1\"\nciphers:\n  min_strength: BOGUS\n  action: FAIL\n",
        );
        assert!(
            err.contains(&format!(
                "Invalid {}: Invalid min_strength",
                name("invalid.yaml")
            )),
            "{err}"
        );

        let err = PolicyLoader::load_from_string("name: a\nversion: \"1\"\nbogus: 1\n")
            .expect_err("unknown key");
        assert!(
            err.to_string()
                .contains("Failed to parse policy YAML: field `bogus`"),
            "{err}"
        );
    }

    #[test]
    fn error_helpers_cover_every_kind_and_segment() {
        let kinds = [
            serde_json::json!(null),
            serde_json::json!(true),
            serde_json::json!(1),
            serde_json::json!("s"),
            serde_json::json!([]),
            serde_json::json!({}),
        ]
        .iter()
        .map(json_kind)
        .collect::<Vec<_>>();
        assert_eq!(
            kinds,
            [
                "nothing",
                "a boolean",
                "a number",
                "a string",
                "a list",
                "a mapping"
            ]
        );

        let other = in_policy("policy 'p'", crate::TlsError::Other("x".to_string()));
        assert!(matches!(other, crate::TlsError::Other(_)));

        #[derive(Debug, serde::Deserialize)]
        enum Shape {
            Wrapped { _inner: u8 },
        }
        let value = serde_json::json!({"Wrapped": {"_inner": "not a number"}});
        let error =
            serde_path_to_error::deserialize::<_, Shape>(value.clone()).expect_err("type mismatch");
        assert!(value_has_path(&value, error.path()));

        let value = serde_json::json!({"not a number": 1});
        let error =
            serde_path_to_error::deserialize::<_, std::collections::HashMap<u8, u8>>(value.clone())
                .expect_err("non-numeric key");
        assert_eq!(error.path().to_string(), "?");
        assert!(value_has_path(&value, error.path()));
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

    /// The shipped gating policies prohibit anonymous suites: they send no
    /// certificate, so the certificate rules never see the server they let
    /// any active attacker impersonate.
    #[test]
    fn gating_example_policies_prohibit_anonymous_suites() {
        use std::path::PathBuf;

        for example in [
            "base-security.yaml",
            "production.yaml",
            "pci-compliant.yaml",
        ] {
            let policy_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("examples/policies")
                .join(example);
            let source = crate::policy::source::FilesystemPolicySource;
            let policy = PolicyLoader::from_source(".", &source)
                .load(&policy_path)
                .expect("example policy should load");
            let patterns = policy
                .ciphers
                .and_then(|ciphers| ciphers.prohibited_patterns)
                .expect("example should prohibit cipher patterns");
            assert!(
                patterns.iter().any(|pattern| {
                    regex::RegexBuilder::new(pattern)
                        .case_insensitive(true)
                        .build()
                        .expect("prohibited pattern should compile")
                        .is_match("TLS_DH_anon_WITH_AES_128_GCM_SHA256")
                }),
                "{example} lets anonymous suites through: {patterns:?}"
            );
        }
    }

    /// A TLS 1.3 server with only the RFC 8446 mandatory suite
    /// (TLS_AES_128_GCM_SHA256) beside ECDHE AES-128-GCM, and, for the PCI
    /// example, static RSA AES-128-GCM (PCI DSS v4.0.1 has no
    /// forward-secrecy mandate), passes the example cipher sections.
    #[test]
    fn example_policies_accept_aes_128_gcm_suites() {
        use crate::ciphers::CipherSuite;
        use crate::ciphers::tester::{CipherCounts, CipherOrder, ProtocolCipherSummary};
        use crate::policy::rules::cipher::CipherRule;
        use crate::protocols::Protocol;
        use std::collections::HashMap;
        use std::path::PathBuf;

        let suite = |protocol: Protocol, name: &str, key_exchange: &str| {
            let cipher = CipherSuite {
                hexcode: String::new(),
                openssl_name: name.to_string(),
                iana_name: name.to_string(),
                // The cipher data's protocol spelling.
                protocol: if protocol == Protocol::TLS13 {
                    "TLSv1.3"
                } else {
                    "TLSv1.2"
                }
                .to_string(),
                key_exchange: key_exchange.to_string(),
                authentication: "RSA".to_string(),
                encryption: "AESGCM(128)".to_string(),
                mac: "AEAD".to_string(),
                bits: 128,
                export: false,
            };
            let counts = CipherCounts {
                total: 1,
                medium_strength: usize::from(cipher.strength().to_string() == "MEDIUM"),
                forward_secrecy: usize::from(cipher.has_forward_secrecy()),
                aead: 1,
                ..CipherCounts::default()
            };
            ProtocolCipherSummary {
                protocol,
                supported_ciphers: vec![cipher],
                server_ordered: false,
                cipher_order: CipherOrder::Client,
                server_preference: vec![],
                preferred_cipher: None,
                counts,
                avg_handshake_time_ms: None,
                failed_probes: 0,
            }
        };
        for (example, tls12_suite, tls12_kx) in [
            (
                "production.yaml",
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                "ECDH",
            ),
            (
                "pci-compliant.yaml",
                "TLS_RSA_WITH_AES_128_GCM_SHA256",
                "RSA",
            ),
            (
                "base-security.yaml",
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                "ECDH",
            ),
        ] {
            let policy_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("examples/policies")
                .join(example);
            let source = crate::policy::source::FilesystemPolicySource;
            let policy = PolicyLoader::from_source(".", &source)
                .load(&policy_path)
                .expect("example policy should load");
            let ciphers = policy.ciphers.expect("example sets a cipher section");
            let results = HashMap::from([
                (
                    Protocol::TLS13,
                    suite(Protocol::TLS13, "TLS_AES_128_GCM_SHA256", "any"),
                ),
                (
                    Protocol::TLS12,
                    suite(Protocol::TLS12, tls12_suite, tls12_kx),
                ),
            ]);
            let violations =
                CipherRule::new(&ciphers, &results, &[Protocol::TLS12, Protocol::TLS13])
                    .evaluate("example.com:443")
                    .expect("cipher rule evaluates");
            assert!(violations.is_empty(), "{example}: {violations:?}");
        }
    }

    /// PCI DSS v4.0.1 allows CBC suites (AEAD is a recommendation) and says
    /// nothing about HTTP compression, so the PCI example does not fail a
    /// server on the LUCKY13 potential exposure every CBC suite carries or
    /// on BREACH's potential exposure, as the bundled pci-dss-v4 pack does
    /// not.
    #[test]
    fn pci_example_policy_passes_cbc_and_compression_potential_exposures() {
        use crate::policy::rules::vulnerability::VulnerabilityRule;
        use crate::vulnerabilities::{Severity, VulnerabilityResult, VulnerabilityType};
        use std::path::PathBuf;

        let policy_path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/policies/pci-compliant.yaml");
        let source = crate::policy::source::FilesystemPolicySource;
        let policy = PolicyLoader::from_source(".", &source)
            .load(&policy_path)
            .expect("example policy should load");
        let vulnerabilities = policy
            .vulnerabilities
            .expect("example sets a vulnerability section");
        let potential = |vuln_type, severity| VulnerabilityResult {
            vuln_type,
            vulnerable: true,
            not_executed: false,
            inconclusive: true,
            details: "potential exposure".to_string(),
            cve: None,
            cwe: None,
            severity,
        };
        let results = [
            potential(VulnerabilityType::LUCKY13, Severity::Low),
            potential(VulnerabilityType::BREACH, Severity::Medium),
        ];

        let violations = VulnerabilityRule::new(&vulnerabilities, &results)
            .evaluate("example.com:443")
            .expect("vulnerability rule evaluates");

        assert!(violations.is_empty(), "{violations:?}");
    }

    /// BREACH's potential exposure only says that the server compresses
    /// HTTP responses, which OWASP and Mozilla Observatory do not fail, so
    /// the production example does not prohibit it by name either.
    #[test]
    fn production_example_policy_passes_compression_potential_exposure() {
        use crate::policy::rules::vulnerability::VulnerabilityRule;
        use crate::vulnerabilities::{Severity, VulnerabilityResult, VulnerabilityType};
        use std::path::PathBuf;

        let policy_path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/policies/production.yaml");
        let source = crate::policy::source::FilesystemPolicySource;
        let policy = PolicyLoader::from_source(".", &source)
            .load(&policy_path)
            .expect("example policy should load");
        let vulnerabilities = policy
            .vulnerabilities
            .expect("example sets a vulnerability section");
        let results = [VulnerabilityResult {
            vuln_type: VulnerabilityType::BREACH,
            vulnerable: true,
            not_executed: false,
            inconclusive: true,
            details: "potential exposure".to_string(),
            cve: None,
            cwe: None,
            severity: Severity::Medium,
        }];

        let violations = VulnerabilityRule::new(&vulnerabilities, &results)
            .evaluate("example.com:443")
            .expect("vulnerability rule evaluates");

        assert!(violations.is_empty(), "{violations:?}");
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
