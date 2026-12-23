//! `extends` between API policies.
//!
//! A policy stored through the API extends another policy of the same tenant
//! namespace, named by its policy ID, like a Kubernetes namespaced reference
//! (a Pod's `configMapRef` names a ConfigMap of its own namespace). The
//! reference is resolved when the policy is created, updated or evaluated,
//! with the same deep merge, cycle and depth checks as `--policy` files, and
//! never reaches another namespace, another principal's policy or a path.

use super::policies::{authorize_policy, policy_id_from_request_name};
use super::policy_storage::sanitized_policy_path;
use crate::api::{middleware::AuthExtension, models::error::ApiError};
use crate::policy::parser::{PolicyDocumentSource, PolicyLoader};
use crate::policy::{FilesystemPolicySource, Policy};
use crate::{Result, TlsError};
use std::path::{Path, PathBuf};

/// Policies of one tenant namespace, as the caller may read them.
struct NamespacePolicySource<'a> {
    namespace_dir: &'a Path,
    auth: &'a AuthExtension,
    /// The policy being created or updated: its ID and its new rules.
    pending: Option<(&'a str, &'a str)>,
}

fn policy_id_of(path: &Path) -> String {
    path.file_stem()
        .unwrap_or(path.as_os_str())
        .to_string_lossy()
        .into_owned()
}

fn unreadable_parent(id: &str, code: &str) -> TlsError {
    TlsError::ConfigError {
        message: format!("extended policy '{id}' could not be read ({code})"),
    }
}

fn invalid_reference(reference: &str) -> TlsError {
    TlsError::ConfigError {
        message: format!(
            "Invalid policy extends reference '{reference}': name the ID of a policy in the same namespace"
        ),
    }
}

impl PolicyDocumentSource for NamespacePolicySource<'_> {
    fn read_to_string(&self, path: &Path) -> Result<String> {
        let id = policy_id_of(path);
        if let Some((pending_id, rules)) = self.pending
            && pending_id == id
        {
            return Ok(rules.to_string());
        }
        // Another principal's policy is reported exactly like a missing one,
        // as GET answers 404 for it.
        let not_found = || TlsError::ConfigError {
            message: format!("extended policy '{id}' was not found in this namespace"),
        };
        if !path.exists() {
            return Err(not_found());
        }
        authorize_policy(path, self.auth).map_err(|error| match error {
            ApiError::NotFound(_) => not_found(),
            other => unreadable_parent(&id, other.error_code()),
        })?;
        FilesystemPolicySource
            .read_to_string(path)
            .map_err(|error| unreadable_parent(&id, error.observability_code()))
    }

    fn resolve_extends(
        &self,
        _current_file: &Path,
        reference: &str,
        _base_dir: &Path,
    ) -> Result<PathBuf> {
        // `base.yaml` names policy `base`, as the stored file name did.
        let id = reference.strip_suffix(".yaml").unwrap_or(reference);
        match policy_id_from_request_name(id) {
            // A namespace with no directory yet holds no policies, so the
            // parent is reported as not found when it is read.
            Ok(valid) if valid == id && !self.namespace_dir.is_dir() => {
                Ok(self.namespace_dir.join(format!("{id}.yaml")))
            }
            Ok(valid) if valid == id => sanitized_policy_path(self.namespace_dir, id)
                .map_err(|_| invalid_reference(reference)),
            _ => Err(invalid_reference(reference)),
        }
    }

    fn document_identity(&self, path: &Path) -> PathBuf {
        PathBuf::from(policy_id_of(path))
    }

    /// Errors name a policy by its ID: the namespace directory on the server
    /// is not the client's business.
    fn display_name(&self, path: &Path) -> String {
        format!("policy '{}'", policy_id_of(path))
    }
}

/// Load the policy at `policy_path` merged over the policies it extends in
/// `namespace_dir`. `pending` replaces the stored rules of the policy being
/// created or updated, so they are validated before they are written.
pub(super) fn load_namespace_policy(
    namespace_dir: &Path,
    auth: &AuthExtension,
    policy_path: &Path,
    pending: Option<(&str, &str)>,
) -> Result<Policy> {
    let source = NamespacePolicySource {
        namespace_dir,
        auth,
        pending,
    };
    PolicyLoader::from_source(namespace_dir, &source).load(policy_path)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::config::Permission;

    const PARENT: &str = "# Principal: owner\n# Tenant: none\nname: Parent\nversion: \"1\"\nprotocols:\n  action: FAIL\n  required: [TLS1.2]\n";
    const CHILD: &str =
        "extends: base\nname: Child\nversion: \"1\"\nprotocols:\n  prohibited: [TLS1.0]\n";

    fn auth(permission: Permission) -> AuthExtension {
        AuthExtension {
            permission,
            key_id: "key".to_string(),
            principal_id: "owner".to_string(),
            tenant_id: None,
        }
    }

    fn load_child(dir: &Path, permission: Permission) -> Result<Policy> {
        let child_path = sanitized_policy_path(dir, "child").expect("child path");
        load_namespace_policy(dir, &auth(permission), &child_path, Some(("child", CHILD)))
    }

    #[test]
    fn child_is_merged_over_its_parent_keeping_the_parent_action() {
        let dir = tempfile::tempdir().expect("namespace");
        std::fs::write(dir.path().join("base.yaml"), PARENT).expect("parent");

        let policy = load_child(dir.path(), Permission::User).expect("child should load");
        let protocols = policy.protocols.expect("protocols section");
        assert_eq!(policy.name, "Child");
        assert_eq!(policy.extends, None);
        assert_eq!(protocols.required, Some(vec!["TLS1.2".to_string()]));
        assert_eq!(protocols.prohibited, Some(vec!["TLS1.0".to_string()]));
    }

    #[test]
    fn unreadable_parent_is_reported_by_id_without_its_path() {
        // Oversized for the owner check (a non-admin caller) ...
        let dir = tempfile::tempdir().expect("namespace");
        let parent = std::fs::File::create(dir.path().join("base.yaml")).expect("parent");
        parent.set_len(1024 * 1024 + 1).expect("oversize parent");
        let error = load_child(dir.path(), Permission::User).expect_err("oversized parent");
        assert!(
            error
                .to_string()
                .contains("extended policy 'base' could not be read (BAD_REQUEST)")
        );

        // ... and unreadable as a document (an administrator skips the owner check).
        let dir = tempfile::tempdir().expect("namespace");
        std::fs::create_dir(dir.path().join("base.yaml")).expect("parent directory");
        let error = load_child(dir.path(), Permission::Admin).expect_err("unreadable parent");
        let message = error.to_string();
        assert!(
            message.contains("extended policy 'base' could not be read"),
            "{message}"
        );
        assert!(
            !message.contains(&dir.path().display().to_string()),
            "{message}"
        );
    }

    #[test]
    fn invalid_policies_are_named_by_id_without_server_paths() {
        let dir = tempfile::tempdir().expect("namespace");
        let namespace = dir.path().display().to_string();
        let child_path = sanitized_policy_path(dir.path(), "child").expect("child path");
        let load = |rules: &str| {
            load_namespace_policy(
                dir.path(),
                &auth(Permission::Admin),
                &child_path,
                Some(("child", rules)),
            )
            .expect_err("invalid policy")
            .to_string()
        };

        let message = load("");
        assert!(
            message.contains("policy 'child': the document is empty"),
            "{message}"
        );
        let message = load("name: [\n");
        assert!(message.contains("policy 'child'"), "{message}");
        assert!(message.contains("line 1 column 7"), "{message}");
        assert!(!message.contains(&namespace), "{message}");

        std::fs::write(
            dir.path().join("base.yaml"),
            "# Principal: owner\n# Tenant: none\nname: B\nversion: \"1\"\nprotocols:\n  action: FAIL\n  bogus: 1\n",
        )
        .expect("parent");
        let message = load(CHILD);
        assert!(
            message.contains("Failed to parse policy 'child'"),
            "{message}"
        );
        assert!(message.contains("(set in policy 'base')"), "{message}");
        assert!(!message.contains(&namespace), "{message}");
    }

    #[cfg(unix)]
    #[test]
    fn parent_symlinked_out_of_the_namespace_is_rejected() {
        let outside = tempfile::tempdir().expect("outside");
        std::fs::write(outside.path().join("secret.yaml"), PARENT).expect("outside policy");
        let dir = tempfile::tempdir().expect("namespace");
        std::os::unix::fs::symlink(
            outside.path().join("secret.yaml"),
            dir.path().join("base.yaml"),
        )
        .expect("symlink");

        let error = load_child(dir.path(), Permission::Admin).expect_err("escaping parent");
        assert!(
            error
                .to_string()
                .contains("Invalid policy extends reference 'base'")
        );
    }
}
