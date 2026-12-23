use crate::api::{
    models::{error::ApiError, request::PolicyRequest},
    state::AppState,
};
use crate::security::sanitize_path;
use chrono::Utc;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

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

/// Subdirectory of `policy_dir` holding one policy namespace per tenant.
const TENANT_NAMESPACES_DIR: &str = "tenants";

/// Directory of a policy namespace. Policy IDs are unique per tenant, like
/// Kubernetes namespaced resources: tenant `T` keeps its policies in
/// `<policy_dir>/tenants/<hex SHA-256 of T>/`, so any tenant ID maps to a
/// fixed-length, path-safe and collision-free directory name. Principals
/// without a tenant use `<policy_dir>/` itself, which is also where policies
/// written before namespacing live.
pub(super) fn policy_namespace_dir(policy_dir: &Path, tenant_id: Option<&str>) -> PathBuf {
    match tenant_id {
        Some(tenant_id) => policy_dir
            .join(TENANT_NAMESPACES_DIR)
            .join(hex::encode(openssl::sha::sha256(tenant_id.as_bytes()))),
        None => policy_dir.to_path_buf(),
    }
}

/// Move policies written before tenant namespacing into their owner's
/// namespace, so they keep working for that owner.
///
/// Before namespacing every policy lived in `<policy_dir>/<id>.yaml`. A file
/// whose `# Tenant:` owner is a tenant moves to that tenant's namespace; files
/// owned by a principal without a tenant stay where they are, which is that
/// namespace already; and files without a `# Principal:` owner (written before
/// ownership was recorded) also stay, readable and writable by administrators
/// only, as before. A file that cannot be read or moved, or whose name is
/// already taken in the target namespace, is left in place and logged; it is
/// then reachable by administrators only, never by another tenant.
pub(crate) fn migrate_legacy_tenant_policies(policy_dir: &Path) -> usize {
    let entries = match fs::read_dir(policy_dir)
        .and_then(Iterator::collect::<std::io::Result<Vec<_>>>)
    {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return 0,
        Err(error) => {
            #[rustfmt::skip]
            tracing::warn!(event_name = "api.policy.migration.failed", operation = "list_policy_directory", error_kind = ?error.kind(), outcome = "skipped", "Legacy policy migration could not list the policy directory");
            return 0;
        }
    };
    let mut migrated = 0;
    for entry in entries {
        let path = entry.path();
        if path.extension().is_none_or(|extension| extension != "yaml") || !path.is_file() {
            continue;
        }
        let tenant_id = match read_policy_owner(&path) {
            Ok(owner) => owner.and_then(|owner| owner.tenant_id),
            Err(error) => {
                #[rustfmt::skip]
                tracing::warn!(event_name = "api.policy.migration.skipped", reason = "unreadable", error_code = error.error_code(), outcome = "left_in_place", "Legacy policy left in the tenant-less namespace");
                continue;
            }
        };
        let Some(tenant_id) = tenant_id else {
            continue;
        };
        match move_policy_into_namespace(policy_dir, &entry.file_name(), &tenant_id) {
            Ok(()) => migrated += 1,
            Err(error) => {
                #[rustfmt::skip]
                tracing::warn!(event_name = "api.policy.migration.skipped", reason = "move_failed", error_kind = ?error.kind(), outcome = "left_in_place", "Legacy policy left in the tenant-less namespace");
            }
        }
    }
    if migrated > 0 {
        #[rustfmt::skip]
        tracing::info!(event_name = "api.policy.migration.completed", migrated, outcome = "success", "Legacy policies moved into their tenant namespaces");
    }
    migrated
}

fn move_policy_into_namespace(
    policy_dir: &Path,
    file_name: &std::ffi::OsStr,
    tenant_id: &str,
) -> std::io::Result<()> {
    let namespace = policy_namespace_dir(policy_dir, Some(tenant_id));
    fs::create_dir_all(&namespace)?;
    let destination = namespace.join(file_name);
    if destination.exists() {
        return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists));
    }
    fs::rename(policy_dir.join(file_name), destination)
}

/// Writes `content` to a temporary file beside `policy_path`, so a policy is
/// published whole by one link or rename and never read half-written.
fn staged_policy_file(policy_path: &Path, content: &str) -> std::io::Result<NamedTempFile> {
    let directory = policy_path.parent().unwrap_or(Path::new("."));
    let mut file = tempfile::Builder::new()
        .prefix(".policy-")
        .suffix(".tmp")
        .tempfile_in(directory)?;
    file.write_all(content.as_bytes())?;
    Ok(file)
}

/// Publishes a new policy only if none exists under that path: of concurrent
/// creators exactly one succeeds and the rest get `AlreadyExists`.
pub(super) fn create_policy_file(policy_path: &Path, content: &str) -> std::io::Result<()> {
    staged_policy_file(policy_path, content)?
        .persist_noclobber(policy_path)
        .map(drop)
        .map_err(std::io::Error::from)
}

/// Atomically replaces a policy: readers see the old or the new file, never a
/// truncated one.
pub(super) fn replace_policy_file(policy_path: &Path, content: &str) -> std::io::Result<()> {
    staged_policy_file(policy_path, content)?
        .persist(policy_path)
        .map(drop)
        .map_err(std::io::Error::from)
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
                owner_metadata_value(&owner.principal_id),
                owner
                    .tenant_id
                    .as_deref()
                    .map_or_else(|| "none".to_string(), owner_metadata_value)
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

/// Owner IDs are stored as JSON strings: that escapes control characters (no
/// metadata line injection) and keeps every ID exact, where the legacy plain
/// form trimmed or rewrote some IDs and read a tenant named `none` as no
/// tenant, locking its owners out of their own policies.
fn owner_metadata_value(value: &str) -> String {
    serde_json::Value::String(value.to_string()).to_string()
}

/// The first `prefix` metadata line's value, and whether it was stored as a
/// JSON string (otherwise it is a legacy plain value).
fn owner_metadata_line(content: &str, prefix: &str) -> Result<Option<(String, bool)>, ApiError> {
    let Some(value) = content
        .lines()
        .find_map(|line| line.strip_prefix(prefix))
        .map(str::trim)
    else {
        return Ok(None);
    };
    if !value.starts_with('"') {
        return Ok(Some((value.to_string(), false)));
    }
    serde_json::from_str(value)
        .map(|value| Some((value, true)))
        .map_err(|_| {
            ApiError::internal_with_diagnostic("read_policy_owner", "invalid_policy_owner")
        })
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
    let principal_id = owner_metadata_line(&content, "# Principal: ")?
        .map(|(value, _)| value)
        .filter(|value| !value.is_empty());
    let Some(principal_id) = principal_id else {
        return Ok(None);
    };
    let tenant_id = match owner_metadata_line(&content, "# Tenant: ")? {
        Some((value, true)) => Some(value),
        // Unquoted values are the legacy form, where `none` meant no tenant.
        Some((value, false)) => Some(value).filter(|value| !value.is_empty() && value != "none"),
        None => None,
    };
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
    fn atomic_policy_writes_create_once_and_replace_whole_files() {
        let directory = tempfile::tempdir().expect("temp dir should be created");
        let policy_path = directory.path().join("policy.yaml");

        create_policy_file(&policy_path, "first").expect("first create should succeed");
        let error = create_policy_file(&policy_path, "second")
            .expect_err("a second create must not overwrite the policy");
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(
            fs::read_to_string(&policy_path).expect("policy should be readable"),
            "first"
        );

        replace_policy_file(&policy_path, "updated").expect("replace should succeed");
        assert_eq!(
            fs::read_to_string(&policy_path).expect("policy should be readable"),
            "updated"
        );

        let blocked = directory.path().join("blocked.yaml");
        fs::create_dir_all(blocked.join("child")).expect("blocking directory should be created");
        assert!(replace_policy_file(&blocked, "x").is_err());
        let leftovers = fs::read_dir(directory.path())
            .expect("directory should be listed")
            .filter(|entry| {
                entry
                    .as_ref()
                    .is_ok_and(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            })
            .count();
        assert_eq!(leftovers, 0, "staged files must not be left behind");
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
    fn policy_owner_ids_round_trip_exactly() {
        let temp_dir = tempfile::tempdir().expect("test assertion should succeed");
        let policy_path = temp_dir.path().join("owned.yaml");
        let request = PolicyRequest {
            name: "Owned".to_string(),
            description: None,
            rules: "rules: []".to_string(),
            enabled: true,
        };
        for owner in [
            PolicyOwner {
                principal_id: "carol".to_string(),
                tenant_id: Some("none".to_string()),
            },
            PolicyOwner {
                principal_id: " spaced\n# Tenant: other".to_string(),
                tenant_id: Some("".to_string()),
            },
            PolicyOwner {
                principal_id: "carol".to_string(),
                tenant_id: None,
            },
        ] {
            let content = build_policy_content_with_owner(&request, Utc::now(), Some(&owner));
            std::fs::write(&policy_path, content).expect("write policy");
            assert_eq!(read_policy_owner(&policy_path).unwrap(), Some(owner));
        }
    }

    #[test]
    fn policy_owner_reads_legacy_plain_ids_and_rejects_broken_json() {
        let temp_dir = tempfile::tempdir().expect("test assertion should succeed");
        let policy_path = temp_dir.path().join("legacy.yaml");
        for (tenant, expected) in [("none", None), ("tenant-a", Some("tenant-a"))] {
            std::fs::write(
                &policy_path,
                format!("# Principal: alice\n# Tenant: {tenant}\nrules: []\n"),
            )
            .expect("write policy");
            assert_eq!(
                read_policy_owner(&policy_path).unwrap(),
                Some(PolicyOwner {
                    principal_id: "alice".to_string(),
                    tenant_id: expected.map(str::to_string),
                })
            );
        }

        std::fs::write(&policy_path, "# Principal: \"alice\nrules: []\n").expect("write policy");
        assert!(matches!(
            read_policy_owner(&policy_path),
            Err(ApiError::Internal(_))
        ));
    }

    #[test]
    fn policy_owner_without_a_tenant_line_has_no_tenant() {
        let temp_dir = tempfile::tempdir().expect("test assertion should succeed");
        let policy_path = temp_dir.path().join("legacy.yaml");
        std::fs::write(&policy_path, "# Principal: alice\nrules: []\n").expect("write policy");

        assert_eq!(
            read_policy_owner(&policy_path).unwrap(),
            Some(PolicyOwner {
                principal_id: "alice".to_string(),
                tenant_id: None,
            })
        );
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

    fn owned_policy(principal: Option<&str>, tenant: Option<&str>) -> String {
        let owner = principal
            .map(|principal| {
                format!(
                    "# Principal: {principal}\n# Tenant: {}\n",
                    tenant.unwrap_or("none")
                )
            })
            .unwrap_or_default();
        format!("# Policy: p\n{owner}\nrules: []\n")
    }

    #[test]
    fn policy_namespaces_are_per_tenant_and_path_safe() {
        let base = Path::new("/policies");
        assert_eq!(policy_namespace_dir(base, None), base);
        let tenant = policy_namespace_dir(base, Some("../../etc"));
        assert_eq!(tenant.parent(), Some(base.join("tenants").as_path()));
        let name = tenant.file_name().unwrap().to_str().unwrap();
        assert_eq!(name.len(), 64);
        assert!(name.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(tenant, policy_namespace_dir(base, Some("../../etc2")));
    }

    #[test]
    fn migration_moves_only_tenant_owned_legacy_policies() {
        let directory = tempfile::tempdir().expect("policy dir");
        let root = directory.path();
        let write = |name: &str, content: String| fs::write(root.join(name), content).unwrap();
        write("moved.yaml", owned_policy(Some("alice"), Some("tenant-a")));
        write("tenantless.yaml", owned_policy(Some("carol"), None));
        write("unowned.yaml", owned_policy(None, None));
        write("notes.txt", owned_policy(Some("alice"), Some("tenant-a")));
        fs::create_dir(root.join("folder.yaml")).unwrap();
        write(
            "huge.yaml",
            "#".repeat(MAX_STORED_POLICY_BYTES as usize + 1),
        );
        write("taken.yaml", owned_policy(Some("alice"), Some("tenant-a")));
        let tenant_a = policy_namespace_dir(root, Some("tenant-a"));
        fs::create_dir_all(&tenant_a).unwrap();
        fs::write(tenant_a.join("taken.yaml"), "existing").unwrap();
        write("blocked.yaml", owned_policy(Some("bob"), Some("tenant-b")));
        let tenant_b = policy_namespace_dir(root, Some("tenant-b"));
        fs::write(&tenant_b, "not a directory").unwrap();

        let output = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = output.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(move || CaptureWriter(writer.clone()))
            .finish();
        let migrated = crate::test_tracing::with_subscriber(subscriber, || {
            migrate_legacy_tenant_policies(root)
        });

        assert_eq!(migrated, 1);
        assert!(tenant_a.join("moved.yaml").is_file());
        assert!(!root.join("moved.yaml").exists());
        for kept in [
            "tenantless.yaml",
            "unowned.yaml",
            "notes.txt",
            "huge.yaml",
            "taken.yaml",
            "blocked.yaml",
        ] {
            assert!(root.join(kept).exists(), "{kept} stays in place");
        }
        assert_eq!(
            fs::read_to_string(tenant_a.join("taken.yaml")).unwrap(),
            "existing"
        );

        let logs = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = logs
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let reasons: Vec<&str> = events
            .iter()
            .filter(|event| event["fields"]["event_name"] == "api.policy.migration.skipped")
            .map(|event| event["fields"]["reason"].as_str().unwrap())
            .collect();
        assert_eq!(reasons.iter().filter(|r| **r == "unreadable").count(), 1);
        assert_eq!(reasons.iter().filter(|r| **r == "move_failed").count(), 2);
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "api.policy.migration.completed"
                && event["fields"]["migrated"] == 1
                && event["level"] == "INFO"
        }));
        assert!(!logs.contains("tenant-a") && !logs.contains("alice"));
    }

    #[test]
    fn migration_handles_missing_and_unlistable_policy_directories() {
        let directory = tempfile::tempdir().expect("policy dir");
        assert_eq!(
            migrate_legacy_tenant_policies(&directory.path().join("missing")),
            0
        );

        let file = directory.path().join("file");
        fs::write(&file, "not a directory").unwrap();
        let output = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = output.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(move || CaptureWriter(writer.clone()))
            .finish();
        let migrated = crate::test_tracing::with_subscriber(subscriber, || {
            migrate_legacy_tenant_policies(&file)
        });
        assert_eq!(migrated, 0);
        let logs = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("api.policy.migration.failed"), "{logs}");
        assert!(logs.contains("\"level\":\"WARN\""), "{logs}");

        let empty = tempfile::tempdir().expect("empty policy dir");
        assert_eq!(migrate_legacy_tenant_policies(empty.path()), 0);
    }

    struct CaptureWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CaptureWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
}
