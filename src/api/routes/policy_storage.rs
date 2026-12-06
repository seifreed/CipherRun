use crate::api::{
    models::{error::ApiError, request::PolicyRequest},
    state::AppState,
};
use crate::security::sanitize_path;
use chrono::Utc;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_STORED_POLICY_BYTES: u64 = 1024 * 1024;

/// Parsed policy metadata: (name, description, created_at, enabled, rules_content, updated_at)
pub(super) type PolicyMetadata = (
    String,
    Option<String>,
    chrono::DateTime<Utc>,
    bool,
    String,
    chrono::DateTime<Utc>,
);

/// Parsed policy file content: (name, description, created_at, enabled, rules_content)
pub(super) type ParsedPolicyContent = (String, Option<String>, chrono::DateTime<Utc>, bool, String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PolicyOwner {
    pub principal_id: String,
    pub tenant_id: Option<String>,
}

pub(super) fn policy_dir_from_state(state: &AppState) -> Result<&PathBuf, ApiError> {
    state.policy_dir.as_ref().ok_or_else(|| {
        ApiError::service_unavailable_with_diagnostic(
            "load_policy_storage",
            "policy_storage_not_configured",
        )
    })
}

pub(super) fn sanitized_policy_path(policy_dir: &Path, id: &str) -> Result<PathBuf, ApiError> {
    let filename = format!("{}.yaml", id);
    sanitize_path(&filename, policy_dir)
        .map_err(|e| ApiError::BadRequest(format!("Invalid policy ID: {}", e)))
}

/// Collapse newlines (and other control characters) in a single-line metadata
/// value so user input cannot inject extra `# Key: value` lines that
/// `parse_policy_file_content` would later honor on read-back (e.g. a name of
/// "Foo\n# Enabled: false" silently disabling the policy).
fn sanitize_metadata_value(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(super) fn build_policy_content(request: &PolicyRequest, now: chrono::DateTime<Utc>) -> String {
    build_policy_content_with_owner(request, now, None)
}

pub(super) fn build_policy_content_with_owner(
    request: &PolicyRequest,
    now: chrono::DateTime<Utc>,
    owner: Option<&PolicyOwner>,
) -> String {
    let description = request
        .description
        .as_deref()
        .map(sanitize_metadata_value)
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| "No description".to_string());
    let owner_metadata = owner
        .map(|owner| {
            format!(
                "# Principal: {}\n# Tenant: {}\n",
                sanitize_metadata_value(&owner.principal_id),
                owner
                    .tenant_id
                    .as_deref()
                    .map(sanitize_metadata_value)
                    .filter(|tenant| !tenant.is_empty())
                    .unwrap_or_else(|| "none".to_string())
            )
        })
        .unwrap_or_default();
    format!(
        "# Policy: {}\n# Description: {}\n# Created: {}\n# Enabled: {}\n{}\n{}",
        sanitize_metadata_value(&request.name),
        description,
        now.to_rfc3339(),
        request.enabled,
        owner_metadata,
        request.rules
    )
}

pub(super) fn read_policy_owner(policy_path: &Path) -> Result<Option<PolicyOwner>, ApiError> {
    let metadata = fs::metadata(policy_path).map_err(|_| {
        ApiError::internal_with_diagnostic("read_policy_metadata", "filesystem_error")
    })?;
    if metadata.len() > MAX_STORED_POLICY_BYTES {
        return Err(ApiError::BadRequest(format!(
            "Policy file is too large: {} bytes (max {})",
            metadata.len(),
            MAX_STORED_POLICY_BYTES
        )));
    }
    let content = fs::read_to_string(policy_path)
        .map_err(|_| ApiError::internal_with_diagnostic("read_policy_file", "filesystem_error"))?;
    let principal_id = content.lines().find_map(|line| {
        line.strip_prefix("# Principal: ")
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    });
    let Some(principal_id) = principal_id else {
        return Ok(None);
    };
    let tenant_id = content.lines().find_map(|line| {
        line.strip_prefix("# Tenant: ")
            .map(str::trim)
            .filter(|value| !value.is_empty() && *value != "none")
            .map(str::to_string)
    });
    Ok(Some(PolicyOwner {
        principal_id,
        tenant_id,
    }))
}

pub(super) fn parse_policy_file_content(
    id: String,
    content: &str,
) -> Result<ParsedPolicyContent, ApiError> {
    let mut name = id;
    let mut description = None;
    let mut created_at = Utc::now();
    let mut enabled = true;
    let mut rules_content = String::new();
    let mut in_metadata = true;

    for line in content.lines() {
        if in_metadata && line.starts_with("# Policy: ") {
            let candidate = line.trim_start_matches("# Policy: ").to_string();
            if !candidate.is_empty() {
                name = candidate;
            }
        } else if in_metadata && line.starts_with("# Description: ") {
            let desc = line.trim_start_matches("# Description: ").to_string();
            if !desc.is_empty() && desc != "No description" {
                description = Some(desc);
            }
        } else if in_metadata && line.starts_with("# Created: ") {
            let date_str = line.trim_start_matches("# Created: ");
            let dt = chrono::DateTime::parse_from_rfc3339(date_str).map_err(|_| {
                ApiError::internal_with_diagnostic(
                    "parse_policy_metadata",
                    "invalid_policy_timestamp",
                )
            })?;
            created_at = dt.with_timezone(&Utc);
        } else if in_metadata && line.starts_with("# Enabled: ") {
            match line.trim_start_matches("# Enabled: ") {
                "true" => enabled = true,
                "false" => enabled = false,
                _ => {}
            }
        } else if !line.starts_with('#') {
            in_metadata = false;
            if !line.trim().is_empty() {
                rules_content.push_str(line);
                rules_content.push('\n');
            }
        }
    }

    Ok((name, description, created_at, enabled, rules_content))
}

pub(super) fn read_policy_with_metadata(
    policy_path: &Path,
    fallback_id: String,
) -> Result<PolicyMetadata, ApiError> {
    let metadata = fs::metadata(policy_path).map_err(|_| {
        ApiError::internal_with_diagnostic("read_policy_metadata", "filesystem_error")
    })?;
    let size = metadata.len();
    if size > MAX_STORED_POLICY_BYTES {
        return Err(ApiError::BadRequest(format!(
            "Policy file is too large: {} bytes (max {})",
            size, MAX_STORED_POLICY_BYTES
        )));
    }

    let content = fs::read_to_string(policy_path)
        .map_err(|_| ApiError::internal_with_diagnostic("read_policy_file", "filesystem_error"))?;
    let (name, description, created_at, enabled, rules_content) =
        parse_policy_file_content(fallback_id, &content)?;

    let updated_at = policy_updated_at(metadata.modified())?;

    Ok((
        name,
        description,
        created_at,
        enabled,
        rules_content,
        updated_at,
    ))
}

fn policy_updated_at(
    modified: std::io::Result<std::time::SystemTime>,
) -> Result<chrono::DateTime<Utc>, ApiError> {
    modified.map(Into::into).map_err(|_| {
        ApiError::internal_with_diagnostic("read_policy_modified_time", "filesystem_error")
    })
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;

    fn parse_policy_content(content: &str) -> ParsedPolicyContent {
        parse_policy_file_content("fallback".to_string(), content)
            .expect("policy content should parse")
    }

    #[test]
    fn parse_policy_file_content_uses_defaults_for_missing_metadata() {
        let (name, description, _created_at, enabled, rules) =
            parse_policy_file_content("fallback".to_string(), "rules:\n  - check: true\n")
                .expect("policy content should parse");

        assert_eq!(name, "fallback");
        assert_eq!(description, None);
        assert!(enabled);
        assert!(rules.contains("check: true"));
    }

    #[test]
    fn parse_policy_file_content_rejects_invalid_created_date() {
        let content = "# Policy: Policy\n# Created: not-a-date\n# Enabled: false\n\nrules: []\n";

        assert!(parse_policy_file_content("fallback".to_string(), content).is_err());
    }

    #[test]
    fn build_policy_content_uses_default_description() {
        let content = build_policy_content(
            &PolicyRequest {
                name: "Policy".to_string(),
                description: None,
                rules: "rules: []".to_string(),
                enabled: true,
            },
            Utc::now(),
        );

        assert!(content.contains("# Description: No description"));
        assert!(content.contains("rules: []"));
    }

    #[test]
    fn build_policy_content_strips_injected_metadata_lines_from_name() {
        let content = build_policy_content(
            &PolicyRequest {
                name: "Foo\n# Enabled: false".to_string(),
                description: None,
                rules: "rules: []".to_string(),
                enabled: true,
            },
            Utc::now(),
        );

        // The newline-injected "# Enabled: false" must be neutralized so the
        // round-trip parser still reads the real enabled flag.
        let (_name, _desc, _created, enabled, _rules) =
            parse_policy_file_content("id".to_string(), &content)
                .expect("policy content should parse");
        assert!(
            enabled,
            "injected metadata must not flip the enabled flag: {content}"
        );
        assert!(!content.contains("\n# Enabled: false\n"));
    }

    #[test]
    fn parse_policy_file_content_handles_partial_metadata_and_empty_rules() {
        let content = "# Policy: Partial\n# Enabled: false\n\n";
        let (name, description, _created_at, enabled, rules) = parse_policy_content(content);

        assert_eq!(name, "Partial");
        assert_eq!(description, None);
        assert!(!enabled);
        assert!(rules.is_empty());
    }

    #[test]
    fn parse_policy_file_content_rejects_partial_invalid_created_metadata() {
        let content =
            "# Description: No description\n# Created: definitely-not-a-date\n\n# comment\n";

        assert!(parse_policy_file_content("fallback".to_string(), content).is_err());
    }

    #[test]
    fn parse_policy_file_content_keeps_non_default_description_with_empty_rules() {
        let content = "# Policy: Partial\n# Description: Custom description\n# Enabled: true\n\n";
        let (name, description, _created_at, enabled, rules) = parse_policy_content(content);

        assert_eq!(name, "Partial");
        assert_eq!(description.as_deref(), Some("Custom description"));
        assert!(enabled);
        assert!(rules.is_empty());
    }

    #[test]
    fn parse_policy_file_content_preserves_non_metadata_rule_lines() {
        let content =
            "# Policy: Example\n# Enabled: true\n\nrules:\n  - type: allow\n# trailing comment\n";
        let (_name, _description, _created_at, enabled, rules) = parse_policy_content(content);

        assert!(enabled);
        assert!(rules.contains("rules:"));
        assert!(rules.contains("- type: allow"));
    }

    #[test]
    fn parse_policy_file_content_ignores_unknown_metadata_comments_before_rules() {
        let content =
            "# Policy: Example\n# Unknown: value\n# Another: value\n\nrules:\n  - enabled: true\n";
        let (name, description, _created_at, enabled, rules) = parse_policy_content(content);

        assert_eq!(name, "Example");
        assert_eq!(description, None);
        assert!(enabled);
        assert!(rules.contains("enabled: true"));
    }

    #[test]
    fn parse_policy_file_content_ignores_blank_lines_before_rules() {
        let content = "# Policy: Example\n# Enabled: false\n\n\nrules:\n  - severity: high\n";
        let (name, _description, _created_at, enabled, rules) = parse_policy_content(content);

        assert_eq!(name, "Example");
        assert!(!enabled);
        assert!(rules.contains("severity: high"));
    }

    #[test]
    fn parse_policy_file_content_treats_indented_comments_inside_rules_as_content_boundary() {
        let content = "# Policy: Example\n# Enabled: true\n\nrules:\n  - severity: high\n  # inline comment\n  - enabled: true\n";
        let (_name, _description, _created_at, enabled, rules) = parse_policy_content(content);

        assert!(enabled);
        assert!(rules.contains("severity: high"));
        assert!(rules.contains("enabled: true"));
    }

    #[test]
    fn parse_policy_file_content_keeps_comments_after_rules_out_of_results() {
        let content = "# Policy: Example\n# Enabled: true\n\nrules:\n  - severity: high\n# post rules comment\n";
        let (_name, _description, _created_at, enabled, rules) = parse_policy_content(content);

        assert!(enabled);
        assert!(rules.contains("severity: high"));
        assert!(!rules.contains("post rules comment"));
    }

    #[test]
    fn parse_policy_file_content_ignores_metadata_comments_between_blank_lines() {
        let content = "# Policy: Example\n\n# Unknown: value\n\nrules:\n  - action: allow\n";
        let (name, description, _created_at, enabled, rules) = parse_policy_content(content);

        assert_eq!(name, "Example");
        assert_eq!(description, None);
        assert!(enabled);
        assert!(rules.contains("action: allow"));
    }

    #[test]
    fn parse_policy_file_content_discards_comment_only_tail_after_rules() {
        let content = "# Policy: Example\n# Enabled: true\n\nrules:\n  - action: allow\n\n# trailing\n# comment\n";
        let (_name, _description, _created_at, enabled, rules) = parse_policy_content(content);

        assert!(enabled);
        assert!(rules.contains("action: allow"));
        assert!(!rules.contains("trailing"));
    }

    #[test]
    fn parse_policy_file_content_last_metadata_wins_for_repeated_fields() {
        let content = "# Policy: First\n# Policy: Second\n# Enabled: false\n# Enabled: true\n\nrules:\n  - action: allow\n";
        let (name, _description, _created_at, enabled, rules) = parse_policy_content(content);

        assert_eq!(name, "Second");
        assert!(enabled);
        assert!(rules.contains("action: allow"));
    }

    #[test]
    fn parse_policy_file_content_last_description_wins_when_repeated() {
        let content = "# Policy: Example\n# Description: First\n# Description: Second\n\nrules:\n  - action: deny\n";
        let (_name, description, _created_at, enabled, rules) = parse_policy_content(content);

        assert_eq!(description.as_deref(), Some("Second"));
        assert!(enabled);
        assert!(rules.contains("action: deny"));
    }

    #[test]
    fn parse_policy_file_content_last_created_timestamp_wins_when_repeated() {
        let content = "# Policy: Example\n# Created: 2025-01-01T00:00:00Z\n# Created: 2025-02-02T00:00:00Z\n\nrules:\n  - action: allow\n";
        let (_name, _description, created_at, enabled, rules) = parse_policy_content(content);

        assert_eq!(created_at.to_rfc3339(), "2025-02-02T00:00:00+00:00");
        assert!(enabled);
        assert!(rules.contains("action: allow"));
    }

    #[test]
    fn parse_policy_file_content_keeps_last_non_empty_policy_name_when_blank_value_follows() {
        let content = "# Policy: Example\n# Policy: \n\nrules:\n  - action: allow\n";
        let (name, _description, _created_at, enabled, rules) = parse_policy_content(content);

        assert_eq!(name, "Example");
        assert!(enabled);
        assert!(rules.contains("action: allow"));
    }

    #[test]
    fn parse_policy_file_content_last_enabled_flag_wins_when_repeated() {
        let content =
            "# Policy: Example\n# Enabled: true\n# Enabled: false\n\nrules:\n  - action: audit\n";
        let (_name, _description, _created_at, enabled, rules) = parse_policy_content(content);

        assert!(!enabled);
        assert!(rules.contains("action: audit"));
    }

    #[test]
    fn parse_policy_file_content_default_description_can_be_overridden_later() {
        let content = "# Policy: Example\n# Description: No description\n# Description: Real description\n\nrules:\n  - action: allow\n";
        let (_name, description, _created_at, enabled, rules) = parse_policy_content(content);

        assert_eq!(description.as_deref(), Some("Real description"));
        assert!(enabled);
        assert!(rules.contains("action: allow"));
    }

    #[test]
    fn parse_policy_file_content_rejects_invalid_created_after_valid_value() {
        let content = "# Policy: Example\n# Created: 2025-01-01T00:00:00Z\n# Created: not-a-date\n\nrules:\n  - action: allow\n";

        assert!(parse_policy_file_content("fallback".to_string(), content).is_err());
    }

    #[test]
    fn parse_policy_file_content_rejects_partial_corrupt_created_metadata_before_rules() {
        let content = "# Policy:\n# Description:\n# Enabled: maybe\n# Created: still-not-a-date\n\nrules:\n  - enforce: true\n";

        assert!(parse_policy_file_content("fallback".to_string(), content).is_err());
    }

    #[test]
    fn parse_policy_file_content_ignores_empty_description_even_when_repeated() {
        let content = "# Policy: Example\n# Description: Useful description\n# Description: \n\nrules:\n  - action: allow\n";
        let (_name, description, _created_at, enabled, rules) = parse_policy_content(content);

        assert_eq!(description.as_deref(), Some("Useful description"));
        assert!(enabled);
        assert!(rules.contains("action: allow"));
    }

    #[test]
    fn parse_policy_file_content_keeps_last_valid_enabled_flag_when_invalid_value_follows() {
        let content =
            "# Policy: Example\n# Enabled: false\n# Enabled: maybe\n\nrules:\n  - action: deny\n";
        let (_name, _description, _created_at, enabled, rules) = parse_policy_content(content);

        assert!(!enabled);
        assert!(rules.contains("action: deny"));
    }

    #[test]
    fn parse_policy_file_content_last_valid_enabled_flag_wins_after_invalid_value() {
        let content =
            "# Policy: Example\n# Enabled: maybe\n# Enabled: false\n\nrules:\n  - action: allow\n";
        let (_name, _description, _created_at, enabled, rules) = parse_policy_content(content);

        assert!(!enabled);
        assert!(rules.contains("action: allow"));
    }

    #[test]
    fn parse_policy_file_content_rejects_invalid_created_before_valid_value() {
        let content = "# Policy: Example\n# Created: invalid-date\n# Created: 2025-03-01T00:00:00Z\n\nrules:\n  - action: audit\n";

        assert!(parse_policy_file_content("fallback".to_string(), content).is_err());
    }

    #[test]
    fn parse_policy_file_content_last_valid_enabled_flag_wins_with_invalid_between_values() {
        let content = "# Policy: Example\n# Enabled: false\n# Enabled: maybe\n# Enabled: true\n\nrules:\n  - action: allow\n";
        let (_name, _description, _created_at, enabled, rules) = parse_policy_content(content);

        assert!(enabled);
        assert!(rules.contains("action: allow"));
    }

    #[test]
    fn parse_policy_file_content_keeps_last_non_default_description_when_empty_value_follows() {
        let content = "# Policy: Example\n# Description: Useful description\n# Description: \n# Description: No description\n\nrules:\n  - action: allow\n";
        let (_name, description, _created_at, enabled, rules) = parse_policy_content(content);

        assert_eq!(description.as_deref(), Some("Useful description"));
        assert!(enabled);
        assert!(rules.contains("action: allow"));
    }

    #[test]
    fn parse_policy_file_content_keeps_last_non_empty_policy_name_when_invalid_metadata_follows() {
        let content =
            "# Policy: Useful\n# Policy: \n# Enabled: maybe\n\nrules:\n  - action: audit\n";
        let (name, description, _created_at, enabled, rules) = parse_policy_content(content);

        assert_eq!(name, "Useful");
        assert_eq!(description, None);
        assert!(enabled);
        assert!(rules.contains("action: audit"));
    }

    #[test]
    fn parse_policy_file_content_rejects_blank_created_after_valid_value() {
        let content = "# Policy: Example\n# Created: 2025-04-01T00:00:00Z\n# Created: \n\nrules:\n  - action: allow\n";

        assert!(parse_policy_file_content("fallback".to_string(), content).is_err());
    }

    #[test]
    fn parse_policy_file_content_last_non_empty_policy_name_wins_after_blank_value() {
        let content = "# Policy: \n# Policy: Useful\n\nrules:\n  - action: allow\n";
        let (name, _description, _created_at, enabled, rules) = parse_policy_content(content);

        assert_eq!(name, "Useful");
        assert!(enabled);
        assert!(rules.contains("action: allow"));
    }

    #[test]
    fn parse_policy_file_content_keeps_last_non_default_description_when_blank_values_repeat() {
        let content = "# Policy: Example\n# Description: Useful description\n# Description: \n# Description: \n\nrules:\n  - action: allow\n";
        let (_name, description, _created_at, enabled, rules) = parse_policy_content(content);

        assert_eq!(description.as_deref(), Some("Useful description"));
        assert!(enabled);
        assert!(rules.contains("action: allow"));
    }

    #[test]
    fn parse_policy_file_content_keeps_last_valid_name_and_description_with_blank_repetitions() {
        let content = "# Policy: Useful\n# Policy: \n# Description: First description\n# Description: \n# Policy: Final\n# Description: Final description\n# Description: \n\nrules:\n  - action: allow\n";
        let (name, description, _created_at, enabled, rules) = parse_policy_content(content);

        assert_eq!(name, "Final");
        assert_eq!(description.as_deref(), Some("Final description"));
        assert!(enabled);
        assert!(rules.contains("action: allow"));
    }

    #[test]
    fn parse_policy_file_content_rejects_blank_created_in_metadata_tail() {
        let content = "# Policy: Useful\n# Description: Useful description\n# Enabled: false\n# Created: 2025-05-01T00:00:00Z\n# Policy: \n# Description: \n# Enabled: maybe\n# Created: \n\nrules:\n  - action: audit\n";

        assert!(parse_policy_file_content("fallback".to_string(), content).is_err());
    }

    #[test]
    fn parse_policy_file_content_rejects_repeated_invalid_created_tail() {
        let content = "# Policy: Useful\n# Enabled: true\n# Created: 2025-06-01T00:00:00Z\n# Enabled: maybe\n# Created: invalid\n# Enabled: \n# Created: \n\nrules:\n  - action: allow\n";

        assert!(parse_policy_file_content("fallback".to_string(), content).is_err());
    }

    #[test]
    fn parse_policy_file_content_keeps_last_valid_name_when_blank_and_default_metadata_follow() {
        let content = "# Policy: Useful\n# Description: Useful description\n# Policy: \n# Description: No description\n# Description: \n\nrules:\n  - action: allow\n";
        let (name, description, _created_at, enabled, rules) = parse_policy_content(content);

        assert_eq!(name, "Useful");
        assert_eq!(description.as_deref(), Some("Useful description"));
        assert!(enabled);
        assert!(rules.contains("action: allow"));
    }

    #[test]
    fn parse_policy_file_content_keeps_last_valid_description_when_default_and_blank_repeat() {
        let content = "# Policy: Useful\n# Description: Useful description\n# Description: No description\n# Description: \n# Description: No description\n\nrules:\n  - action: allow\n";
        let (_name, description, _created_at, enabled, rules) = parse_policy_content(content);

        assert_eq!(description.as_deref(), Some("Useful description"));
        assert!(enabled);
        assert!(rules.contains("action: allow"));
    }

    #[test]
    fn parse_policy_file_content_last_valid_description_wins_after_default_and_blank_noise() {
        let content = "# Policy: Useful\n# Description: No description\n# Description: \n# Description: Final description\n# Description: No description\n# Description: \n\nrules:\n  - action: allow\n";
        let (_name, description, _created_at, enabled, rules) = parse_policy_content(content);

        assert_eq!(description.as_deref(), Some("Final description"));
        assert!(enabled);
        assert!(rules.contains("action: allow"));
    }

    #[test]
    fn parse_policy_file_content_keeps_last_valid_name_when_default_and_blank_noise_follow() {
        let content = "# Policy: Useful\n# Policy: \n# Policy: Useful Final\n# Policy: \n# Description: No description\n\nrules:\n  - action: allow\n";
        let (name, description, _created_at, enabled, rules) = parse_policy_content(content);

        assert_eq!(name, "Useful Final");
        assert_eq!(description, None);
        assert!(enabled);
        assert!(rules.contains("action: allow"));
    }

    #[test]
    fn parse_policy_file_content_keeps_last_valid_name_after_default_description_noise() {
        let content = "# Policy: Useful\n# Description: No description\n# Policy: Final\n# Description: \n# Description: No description\n\nrules:\n  - action: allow\n";
        let (name, description, _created_at, enabled, rules) = parse_policy_content(content);

        assert_eq!(name, "Final");
        assert_eq!(description, None);
        assert!(enabled);
        assert!(rules.contains("action: allow"));
    }

    #[test]
    fn parse_policy_file_content_keeps_last_valid_enabled_after_blank_and_invalid_noise() {
        let content = "# Policy: Useful\n# Enabled: false\n# Enabled: \n# Enabled: maybe\n# Enabled: true\n# Enabled: \n\nrules:\n  - action: allow\n";
        let (_name, _description, _created_at, enabled, rules) = parse_policy_content(content);

        assert!(enabled);
        assert!(rules.contains("action: allow"));
    }

    #[test]
    fn parse_policy_file_content_rejects_blank_and_invalid_created_noise() {
        let content = "# Policy: Useful\n# Created: 2025-07-01T00:00:00Z\n# Created: \n# Created: invalid\n# Created: 2025-08-01T00:00:00Z\n# Created: \n\nrules:\n  - action: allow\n";

        assert!(parse_policy_file_content("fallback".to_string(), content).is_err());
    }

    #[test]
    fn parse_policy_file_content_rejects_invalid_created_after_default_noise() {
        let content = "# Policy: Strong TLS\n# Description: Enforce hardened baseline\n# Enabled: true\n# Created: 2025-01-01T00:00:00Z\n# Policy: \n# Description: No description\n# Enabled: \n# Enabled: maybe\n# Created: \n# Created: invalid\n\nrules:\n  - action: allow\n";

        assert!(parse_policy_file_content("fallback".to_string(), content).is_err());
    }

    #[test]
    fn parse_policy_file_content_keeps_last_valid_enabled_when_invalid_tail_repeats() {
        let content = "# Policy: Useful\n# Enabled: false\n# Enabled: true\n# Enabled: maybe\n# Enabled: \n# Enabled: invalid\n\nrules:\n  - action: allow\n";
        let (_name, _description, _created_at, enabled, rules) = parse_policy_content(content);

        assert!(enabled);
        assert!(rules.contains("action: allow"));
    }

    #[test]
    fn parse_policy_file_content_keeps_last_valid_policy_after_blank_and_default_tail() {
        let content = "# Policy: Initial\n# Policy: Final Policy\n# Policy: \n# Description: No description\n# Policy: \n\nrules:\n  - action: allow\n";
        let (name, _description, _created_at, enabled, rules) = parse_policy_content(content);

        assert_eq!(name, "Final Policy");
        assert!(enabled);
        assert!(rules.contains("action: allow"));
    }

    #[test]
    fn parse_policy_file_content_keeps_last_valid_description_after_blank_and_default_tail() {
        let content = "# Description: Initial description\n# Description: Final description\n# Description: \n# Description: No description\n\nrules:\n  - action: allow\n";
        let (_name, description, _created_at, enabled, rules) = parse_policy_content(content);

        assert_eq!(description.as_deref(), Some("Final description"));
        assert!(enabled);
        assert!(rules.contains("action: allow"));
    }

    #[test]
    fn parse_policy_file_content_keeps_last_valid_enabled_after_false_tail_noise() {
        let content = "# Enabled: true\n# Enabled: false\n# Enabled: \n# Enabled: invalid\n# Enabled: true\n\nrules:\n  - action: allow\n";
        let (_name, _description, _created_at, enabled, rules) = parse_policy_content(content);

        assert!(enabled);
        assert!(rules.contains("action: allow"));
    }

    #[test]
    fn sanitized_policy_path_rejects_traversal() {
        let base = std::env::temp_dir();
        let err = sanitized_policy_path(&base, "../escape").expect_err("path should be rejected");
        assert!(err.to_string().contains("Invalid policy ID"));
    }

    #[test]
    fn read_policy_owner_returns_none_for_legacy_policy_without_principal() {
        let temp_dir = tempfile::tempdir().expect("test assertion should succeed");
        let policy_path = temp_dir.path().join("legacy.yaml");
        std::fs::write(&policy_path, "# Policy: Legacy\nrules: []\n").expect("write legacy policy");

        assert_eq!(read_policy_owner(&policy_path).unwrap(), None);
    }

    #[test]
    fn policy_readers_hide_missing_file_and_invalid_utf8_details() {
        let temp_dir = tempfile::tempdir().expect("test assertion should succeed");
        let missing_path = temp_dir.path().join("missing.yaml");
        let missing_owner = read_policy_owner(&missing_path).unwrap_err();
        let missing_policy =
            read_policy_with_metadata(&missing_path, "fallback".to_string()).unwrap_err();

        let invalid_path = temp_dir.path().join("invalid.yaml");
        std::fs::write(&invalid_path, [0xff]).expect("write invalid UTF-8 policy");
        let invalid_owner = read_policy_owner(&invalid_path).unwrap_err();
        let invalid_policy =
            read_policy_with_metadata(&invalid_path, "fallback".to_string()).unwrap_err();

        for error in [missing_owner, missing_policy, invalid_owner, invalid_policy] {
            assert!(matches!(error, ApiError::Internal(_)));
            assert!(
                !error
                    .to_string()
                    .contains(temp_dir.path().to_str().unwrap())
            );
        }
    }

    #[test]
    fn policy_updated_at_hides_filesystem_error_details() {
        let error = policy_updated_at(Err(std::io::Error::other("private filesystem detail")))
            .expect_err("unavailable modification time should be sanitized");

        assert!(matches!(error, ApiError::Internal(_)));
        assert!(!error.to_string().contains("private filesystem detail"));
    }

    #[test]
    fn read_policy_owner_rejects_oversized_file_before_read() {
        let temp_dir = tempfile::tempdir().expect("test assertion should succeed");
        let policy_path = temp_dir.path().join("policy.yaml");
        let file = File::create(&policy_path).expect("create policy file");
        file.set_len(MAX_STORED_POLICY_BYTES + 1)
            .expect("size policy file");

        let error = read_policy_owner(&policy_path)
            .expect_err("oversized policy should fail before reading");

        assert!(matches!(error, ApiError::BadRequest(_)));
        assert!(error.to_string().contains("Policy file is too large"));
    }

    #[test]
    fn read_policy_with_metadata_uses_created_at_when_modified_unavailable() {
        let temp_dir =
            std::env::temp_dir().join(format!("policy-storage-test-{}", std::process::id()));
        std::fs::create_dir_all(&temp_dir).expect("create dir");
        let policy_path = temp_dir.join("policy.yaml");
        let content =
            "# Policy: Policy\n# Created: 2024-01-02T03:04:05Z\n# Enabled: true\n\nrules: []\n";
        std::fs::write(&policy_path, content).expect("write policy");

        let (name, description, created_at, enabled, rules, updated_at) =
            read_policy_with_metadata(&policy_path, "fallback".to_string()).expect("read policy");

        assert_eq!(name, "Policy");
        assert_eq!(description, None);
        assert!(enabled);
        assert_eq!(rules.trim(), "rules: []");
        assert!(updated_at >= created_at);

        let _ = std::fs::remove_file(policy_path);
        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn read_policy_with_metadata_rejects_oversized_file_before_read() {
        let temp_dir = tempfile::tempdir().expect("test assertion should succeed");
        let policy_path = temp_dir.path().join("policy.yaml");
        let file = File::create(&policy_path).expect("test assertion should succeed");
        file.set_len(MAX_STORED_POLICY_BYTES + 1)
            .expect("test assertion should succeed");

        let err = read_policy_with_metadata(&policy_path, "fallback".to_string())
            .expect_err("oversized stored policy should fail before reading");

        assert!(err.to_string().contains("Policy file is too large"));
    }
}
