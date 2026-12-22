// Policy Routes

use super::policy_storage::{
    PolicyOwner, build_policy_content_with_owner, policy_dir_from_state, read_policy_owner,
    read_policy_with_metadata, sanitized_policy_path,
};
use crate::api::field_validation::{FieldValidationQuery, ValidatedJson};
use crate::api::{
    adapters::policy as policy_adapter,
    middleware::AuthExtension,
    models::{
        error::{ApiError, ApiErrorResponse},
        request::{PolicyEvaluationRequest, PolicyRequest},
        response::{PolicyEvaluationResponse, PolicyResponse},
    },
    presenters::{
        policy::present_policy_evaluation,
        policy_response::{present_created_policy, present_loaded_policy},
        target_input::scan_request_from_target_and_options,
    },
    state::AppState,
};
use crate::application::{PolicyEvaluatorPort, PolicySource as _, ScannerPort};
use crate::policy::FilesystemPolicySource;
use crate::policy::parser::PolicyLoader;
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::StatusCode,
};
use chrono::Utc;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

const MAX_POLICY_ID_BYTES: usize = 200;

fn existing_policy_path(policy_dir: &std::path::Path, id: &str) -> Result<PathBuf, ApiError> {
    let policy_path = sanitized_policy_path(policy_dir, id)?;
    if !policy_path.exists() {
        return Err(ApiError::NotFound(format!("Policy {} not found", id)));
    }

    Ok(policy_path)
}

fn authorize_policy(policy_path: &std::path::Path, auth: &AuthExtension) -> Result<(), ApiError> {
    if auth.permission == crate::api::config::Permission::Admin {
        return Ok(());
    }
    let owner = read_policy_owner(policy_path)?;
    if owner.as_ref().is_some_and(|owner| {
        owner.principal_id == auth.principal_id && owner.tenant_id == auth.tenant_id
    }) {
        Ok(())
    } else {
        Err(ApiError::NotFound("Policy not found".to_string()))
    }
}

fn audit_policy_transition(event_name: &'static str, auth: &AuthExtension, enabled: bool) {
    #[rustfmt::skip]
    tracing::info!(event_name, actor_permission = ?auth.permission, tenant_scoped = auth.tenant_id.is_some(), enabled, "API policy configuration changed");
}

#[cfg_attr(coverage_nightly, inline(never))]
fn policy_id_from_request_name(name: &str) -> Result<String, ApiError> {
    if name.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "Policy name cannot be empty".to_string(),
        ));
    }

    let policy_id = sanitize_filename(name);
    if !policy_id.chars().any(char::is_alphanumeric) {
        return Err(ApiError::BadRequest(
            "Policy name must contain at least one letter or number".to_string(),
        ));
    }
    if policy_id.len() > MAX_POLICY_ID_BYTES {
        return Err(ApiError::BadRequest(format!(
            "Policy name is too long (max {} filename bytes)",
            MAX_POLICY_ID_BYTES
        )));
    }

    Ok(policy_id)
}

/// Create or update policy
///
/// Creates a new policy or updates an existing one
#[utoipa::path(
    post,
    path = "/api/v1/policies",
    tag = "policies",
    params(FieldValidationQuery),
    request_body = PolicyRequest,
    responses(
        (status = 201, description = "Policy created", body = PolicyResponse),
        (status = 400, description = "Invalid policy", body = ApiErrorResponse)
    ),
    security(
        ("api_key" = [])
    )
)]
#[cfg_attr(coverage_nightly, inline(never))]
pub async fn create_policy(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthExtension>,
    ValidatedJson(request): ValidatedJson<PolicyRequest>,
) -> Result<(StatusCode, Json<PolicyResponse>), ApiError> {
    let policy_dir = policy_dir_from_state(&state)?;

    fs::create_dir_all(policy_dir).map_err(|_| {
        ApiError::internal_with_diagnostic("create_policy_directory", "filesystem_error")
    })?;

    // Validate policy YAML by parsing it
    PolicyLoader::load_from_string(&request.rules)
        .map_err(|e| ApiError::BadRequest(format!("Invalid policy YAML: {}", e)))?;

    let policy_id = policy_id_from_request_name(&request.name)?;
    let policy_path = sanitized_policy_path(policy_dir, &policy_id)?;
    // This handler creates or updates a policy. Report 200 OK when overwriting an
    // existing policy and 201 Created only for a genuinely new one.
    let existed = policy_path.exists();
    if existed {
        authorize_policy(&policy_path, &auth)?;
    }
    let owner = if existed {
        read_policy_owner(&policy_path)?.unwrap_or_else(|| PolicyOwner {
            principal_id: auth.principal_id.clone(),
            tenant_id: auth.tenant_id.clone(),
        })
    } else {
        PolicyOwner {
            principal_id: auth.principal_id.clone(),
            tenant_id: auth.tenant_id.clone(),
        }
    };
    let now = Utc::now();
    let policy_content = build_policy_content_with_owner(&request, now, Some(&owner));

    fs::write(&policy_path, policy_content)
        .map_err(|_| ApiError::internal_with_diagnostic("write_policy_file", "filesystem_error"))?;

    let status = if existed {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    audit_policy_transition(
        if existed {
            "security.policy.updated"
        } else {
            "security.policy.created"
        },
        &auth,
        request.enabled,
    );

    Ok((
        status,
        Json(present_created_policy(policy_id, request, now)),
    ))
}

/// Get policy
///
/// Returns details of a specific policy
#[utoipa::path(
    get,
    path = "/api/v1/policies/{id}",
    tag = "policies",
    params(
        ("id" = String, Path, description = "Policy ID")
    ),
    responses(
        (status = 200, description = "Policy details", body = PolicyResponse),
        (status = 404, description = "Policy not found", body = ApiErrorResponse)
    ),
    security(
        ("api_key" = [])
    )
)]
#[cfg_attr(coverage_nightly, inline(never))]
pub async fn get_policy(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(auth): Extension<AuthExtension>,
) -> Result<Json<PolicyResponse>, ApiError> {
    let policy_dir = policy_dir_from_state(&state)?;
    let policy_path = existing_policy_path(policy_dir, &id)?;
    authorize_policy(&policy_path, &auth)?;

    let (name, description, created_at, enabled, rules_content, updated_at) =
        read_policy_with_metadata(&policy_path, id.clone())?;

    Ok(Json(present_loaded_policy(
        id,
        name,
        description,
        rules_content,
        enabled,
        created_at,
        updated_at,
    )))
}

/// Evaluate policy
///
/// Evaluates a target against a specific policy
#[utoipa::path(
    post,
    path = "/api/v1/policies/{id}/evaluate",
    tag = "policies",
    params(
        ("id" = String, Path, description = "Policy ID"),
        FieldValidationQuery
    ),
    request_body = PolicyEvaluationRequest,
    responses(
        (status = 200, description = "Policy evaluation result", body = PolicyEvaluationResponse),
        (status = 400, description = "Invalid target or scan options", body = ApiErrorResponse),
        (status = 404, description = "Policy not found", body = ApiErrorResponse)
    ),
    security(
        ("api_key" = [])
    )
)]
#[cfg_attr(coverage_nightly, inline(never))]
pub async fn evaluate_policy(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(auth): Extension<AuthExtension>,
    ValidatedJson(request): ValidatedJson<PolicyEvaluationRequest>,
) -> Result<Json<PolicyEvaluationResponse>, ApiError> {
    let scanner = crate::scanner::DefaultScannerPort;
    let evaluator = crate::policy::evaluator::DefaultPolicyEvaluator;

    evaluate_policy_with_services(
        State(state),
        Path(id),
        Extension(auth),
        ValidatedJson(request),
        &scanner,
        &evaluator,
    )
    .await
}

async fn evaluate_policy_with_services(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(auth): Extension<AuthExtension>,
    ValidatedJson(request): ValidatedJson<PolicyEvaluationRequest>,
    scanner: &dyn ScannerPort,
    evaluator: &dyn PolicyEvaluatorPort,
) -> Result<Json<PolicyEvaluationResponse>, ApiError> {
    let policy_dir = policy_dir_from_state(&state)?;
    let policy_path = existing_policy_path(policy_dir, &id)?;
    authorize_policy(&policy_path, &auth)?;

    let policy = FilesystemPolicySource
        .load_policy(&policy_path)
        .map_err(|error| {
            ApiError::internal_with_diagnostic(
                "load_policy_for_evaluation",
                error.observability_code(),
            )
        })?;

    let options = request
        .options
        .unwrap_or_else(crate::api::models::request::ScanOptions::full);
    let mut scan_request = scan_request_from_target_and_options(&request.target, &options)?;
    // Same administrator network scope as queued scans (`worker_allowed_cidrs`).
    scan_request.network.allow_cidrs = state.config.worker_allowed_cidrs.clone();
    let (scan_results, policy_result) =
        policy_adapter::run_policy_check(scanner, evaluator, &policy, scan_request).await?;

    Ok(Json(present_policy_evaluation(
        id,
        policy.name,
        scan_results.target,
        &policy_result,
    )))
}

/// Sanitize filename to make it safe for filesystem
///
/// SECURITY: This only sanitizes the filename portion, not the full path.
/// For full path safety, use sanitize_path() which prevents traversal.
fn sanitize_filename(name: &str) -> String {
    // Remove any path separators
    let name = name.replace(['/', '\\'], "_");

    // Remove null bytes
    let name = name.replace('\0', "");

    // Convert to safe characters
    name.chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' {
                c
            } else if c.is_whitespace() {
                '-'
            } else {
                '_'
            }
        })
        .collect::<String>()
        .to_lowercase()
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::config::ApiConfig;
    use crate::api::config::Permission;
    use crate::api::jobs::{InMemoryJobQueue, ScanExecutor};
    use crate::api::middleware::AuthExtension;
    use crate::api::middleware::rate_limit::PerKeyRateLimiter;
    use crate::api::models::request::{PolicyEvaluationRequest, PolicyRequest};
    use crate::api::routes::policy_storage::parse_policy_file_content;
    use crate::api::state::{ApiStats, AppState};
    use axum::extract::{Path, State};
    use axum::{Extension, Json};
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::Instant;
    use tokio::sync::RwLock;
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone)]
    struct CapturedOutput(Arc<Mutex<Vec<u8>>>);

    struct CapturedOutputWriter(Arc<Mutex<Vec<u8>>>);

    impl<'a> MakeWriter<'a> for CapturedOutput {
        type Writer = CapturedOutputWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CapturedOutputWriter(self.0.clone())
        }
    }

    impl Write for CapturedOutputWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn build_state(policy_dir: PathBuf) -> Arc<AppState> {
        let config = Arc::new(ApiConfig::default());
        let job_queue = Arc::new(InMemoryJobQueue::new(10));
        let executor = Arc::new(ScanExecutor::new(job_queue.clone(), 1));
        let progress_tx = executor.progress_broadcaster();

        Arc::new(AppState {
            credential_store: crate::api::config::ApiCredentialStore::new(&config),
            config,
            job_queue,
            executor,
            progress_tx,
            start_time: Instant::now(),
            stats: Arc::new(RwLock::new(ApiStats::default())),
            rate_limiter: Arc::new(PerKeyRateLimiter::new(100)),
            db_pool: None,
            policy_dir: Some(policy_dir),
            stream_tickets: Arc::new(crate::api::ws::tickets::StreamTicketManager::new().unwrap()),
            results_store: None,
        })
    }

    fn sample_policy_yaml() -> String {
        r#"
name: "Test Policy"
version: "1.0"
protocols:
  action: "FAIL"
  required:
    - "TLS1.2"
"#
        .trim()
        .to_string()
    }

    fn policy_state() -> (tempfile::TempDir, Arc<AppState>) {
        let dir = tempfile::tempdir().expect("policy dir should be created");
        let state = build_state(dir.path().to_path_buf());
        (dir, state)
    }

    fn policy_request(name: impl Into<String>, rules: impl Into<String>) -> PolicyRequest {
        PolicyRequest {
            name: name.into(),
            description: None,
            rules: rules.into(),
            enabled: true,
        }
    }

    struct SuccessfulPolicyScanner;

    #[async_trait::async_trait]
    impl crate::application::ports::ScannerPort for SuccessfulPolicyScanner {
        async fn scan(
            &self,
            _request: crate::application::ScanRequest,
        ) -> crate::Result<crate::scanner::ScanResults> {
            Ok(crate::scanner::ScanResults {
                target: "example.test:443".to_string(),
                ..Default::default()
            })
        }
    }

    #[tokio::test]
    async fn test_evaluate_policy_returns_presented_success_result() {
        let (_dir, state) = policy_state();
        let (_, Json(created)) = create_policy(
            State(state.clone()),
            test_auth(),
            ValidatedJson(policy_request("Test Policy", sample_policy_yaml())),
        )
        .await
        .expect("policy should be created");
        let evaluator = crate::policy::evaluator::DefaultPolicyEvaluator;
        let Json(response) = evaluate_policy_with_services(
            State(state),
            Path(created.id.clone()),
            test_auth(),
            ValidatedJson(PolicyEvaluationRequest {
                target: "example.test:443".to_string(),
                options: None,
            }),
            &SuccessfulPolicyScanner,
            &evaluator,
        )
        .await
        .expect("successful scan and evaluation should return a response");

        assert_eq!(response.policy_id, created.id);
        assert_eq!(response.policy_name, "Test Policy");
        assert_eq!(response.target, "example.test:443");
        assert!(!response.compliant);
        assert_eq!(response.checks.len(), 1);
        assert!(!response.scan_id.is_empty());
    }

    struct ScopeCheckingPolicyScanner(Vec<ipnetwork::IpNetwork>);

    #[async_trait::async_trait]
    impl crate::application::ports::ScannerPort for ScopeCheckingPolicyScanner {
        async fn scan(
            &self,
            request: crate::application::ScanRequest,
        ) -> crate::Result<crate::scanner::ScanResults> {
            assert_eq!(request.network.allow_cidrs, self.0);
            Ok(crate::scanner::ScanResults {
                target: "internal.example.com:443".to_string(),
                ..Default::default()
            })
        }
    }

    #[tokio::test]
    async fn test_evaluate_policy_scans_within_the_worker_cidr_scope() {
        let (dir, base) = policy_state();
        drop(base);
        let allowed: Vec<ipnetwork::IpNetwork> = vec!["10.20.0.0/16".parse().unwrap()];
        let base = Arc::try_unwrap(build_state(dir.path().to_path_buf()))
            .unwrap_or_else(|_| panic!("fresh state has one owner"));
        let state = Arc::new(AppState {
            config: Arc::new(ApiConfig {
                worker_allowed_cidrs: allowed.clone(),
                ..ApiConfig::default()
            }),
            ..base
        });
        let (_, Json(created)) = create_policy(
            State(state.clone()),
            test_auth(),
            ValidatedJson(policy_request("Scoped Policy", sample_policy_yaml())),
        )
        .await
        .expect("policy should be created");

        let evaluator = crate::policy::evaluator::DefaultPolicyEvaluator;
        let Json(response) = evaluate_policy_with_services(
            State(state),
            Path(created.id),
            test_auth(),
            ValidatedJson(PolicyEvaluationRequest {
                target: "internal.example.com:443".to_string(),
                options: None,
            }),
            &ScopeCheckingPolicyScanner(allowed),
            &evaluator,
        )
        .await
        .expect("scoped scan and evaluation should return a response");

        assert_eq!(response.target, "internal.example.com:443");
    }

    fn auth_for(principal_id: &str, permission: Permission) -> Extension<AuthExtension> {
        Extension(AuthExtension {
            permission,
            key_id: "test-key".to_string(),
            principal_id: principal_id.to_string(),
            tenant_id: Some("test-tenant".to_string()),
        })
    }

    fn test_auth() -> Extension<AuthExtension> {
        auth_for("test-principal", Permission::User)
    }

    fn admin_auth() -> Extension<AuthExtension> {
        auth_for("admin-principal", Permission::Admin)
    }

    #[test]
    fn policy_audit_events_exclude_policy_and_owner_identifiers() {
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(output.clone())
            .finish();
        let auth = AuthExtension {
            permission: Permission::Admin,
            key_id: "sensitive-key-id".to_string(),
            principal_id: "sensitive-principal-id".to_string(),
            tenant_id: Some("sensitive-tenant-id".to_string()),
        };

        crate::test_tracing::with_subscriber(subscriber, || {
            audit_policy_transition("security.policy.created", &auth, true);
            audit_policy_transition("security.policy.updated", &auth, false);
        });

        let logs = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("security.policy.created"));
        assert!(logs.contains("security.policy.updated"));
        assert!(logs.contains("tenant_scoped=true"));
        assert!(!logs.contains("sensitive-key-id"));
        assert!(!logs.contains("sensitive-principal-id"));
        assert!(!logs.contains("sensitive-tenant-id"));
    }

    #[tokio::test]
    async fn test_create_and_get_policy() {
        let (_dir, state) = policy_state();

        let mut request = policy_request("Test Policy", sample_policy_yaml());
        request.description = Some("Test policy description".to_string());

        let (_, Json(created)) =
            create_policy(State(state.clone()), test_auth(), ValidatedJson(request))
                .await
                .expect("policy creation should succeed");

        let fetched = get_policy(State(state), Path(created.id.clone()), test_auth())
            .await
            .expect("policy fetch should succeed")
            .0;

        assert_eq!(fetched.id, created.id);
        assert_eq!(fetched.name, "Test Policy");
        assert!(fetched.rules.contains("protocols"));
    }

    #[tokio::test]
    async fn policy_directory_creation_failure_is_mapped_to_internal_error() {
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let policy_dir = directory.path().join("not-a-directory");
        fs::write(&policy_dir, "file").expect("policy path blocker should be created");
        let state = build_state(policy_dir);

        let error = create_policy(
            State(state),
            test_auth(),
            ValidatedJson(policy_request("Policy", sample_policy_yaml())),
        )
        .await
        .expect_err("policy directory creation should fail");

        assert_eq!(error.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn policy_write_failure_is_mapped_to_internal_error_without_changing_file() {
        use std::os::unix::fs::PermissionsExt;

        let (directory, state) = policy_state();
        let policy_id = policy_id_from_request_name("ReadOnlyPolicy")
            .expect("test policy name should be valid");
        let policy_path = directory.path().join(format!("{policy_id}.yaml"));
        let original = "# Principal: existing-owner\n# Tenant: test-tenant\n";
        fs::write(&policy_path, original).expect("policy fixture should be written");
        fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o400))
            .expect("policy fixture should become read-only");

        let error = create_policy(
            State(state),
            admin_auth(),
            ValidatedJson(policy_request("ReadOnlyPolicy", sample_policy_yaml())),
        )
        .await
        .expect_err("read-only policy updates should fail");

        assert_eq!(error.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(error.error_code(), "INTERNAL_ERROR");
        assert_eq!(
            fs::read_to_string(policy_path).expect("existing policy should remain readable"),
            original,
            "failed update must not alter the existing policy"
        );
    }

    #[tokio::test]
    async fn policy_access_is_scoped_to_owner_and_admin_updates_keep_owner() {
        let (_dir, state) = policy_state();
        let create_request = policy_request("Owned Policy", sample_policy_yaml());
        let (_, Json(created)) = create_policy(
            State(state.clone()),
            test_auth(),
            ValidatedJson(create_request),
        )
        .await
        .expect("policy creation should succeed");

        let other = get_policy(
            State(state.clone()),
            Path(created.id.clone()),
            auth_for("other-principal", Permission::User),
        )
        .await
        .expect_err("another principal must not read the policy");
        assert!(matches!(other, ApiError::NotFound(_)));

        let update_request = policy_request("Owned Policy", sample_policy_yaml());
        let _ = create_policy(
            State(state.clone()),
            admin_auth(),
            ValidatedJson(update_request),
        )
        .await
        .expect("admin update should succeed");
        let _ = get_policy(State(state), Path(created.id), test_auth())
            .await
            .expect("original owner must retain access after admin update");
    }

    #[tokio::test]
    async fn admin_update_assigns_ownership_to_legacy_policy_without_owner_metadata() {
        let (directory, state) = policy_state();
        let (_, Json(created)) = create_policy(
            State(state.clone()),
            test_auth(),
            ValidatedJson(policy_request("Legacy Policy", sample_policy_yaml())),
        )
        .await
        .expect("policy creation should succeed");
        let policy_path = directory.path().join(format!("{}.yaml", created.id));
        let content = fs::read_to_string(&policy_path).expect("policy should be readable");
        let legacy_content = content
            .lines()
            .filter(|line| !line.starts_with("# Principal: ") && !line.starts_with("# Tenant: "))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&policy_path, legacy_content).expect("legacy policy should be written");

        let (_, Json(_)) = create_policy(
            State(state.clone()),
            admin_auth(),
            ValidatedJson(policy_request("Legacy Policy", sample_policy_yaml())),
        )
        .await
        .expect("admin should update a legacy policy");

        let Json(_) = get_policy(
            State(state.clone()),
            Path(created.id.clone()),
            auth_for("admin-principal", Permission::User),
        )
        .await
        .expect("admin updater should become the legacy policy owner");
        let old_owner = get_policy(State(state), Path(created.id), test_auth())
            .await
            .expect_err("the prior owner should not retain access after fallback ownership");
        assert!(matches!(old_owner, ApiError::NotFound(_)));
    }

    #[tokio::test]
    async fn test_create_policy_invalid_yaml() {
        let (_dir, state) = policy_state();
        let request = policy_request("Broken Policy", "not: [valid");

        let err = create_policy(State(state), test_auth(), ValidatedJson(request))
            .await
            .expect_err("invalid policy should error");

        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn test_create_policy_rejects_empty_request_name() {
        let (_dir, state) = policy_state();
        let request = policy_request(" \t ", sample_policy_yaml());

        let err = create_policy(State(state), test_auth(), ValidatedJson(request))
            .await
            .expect_err("empty request name should fail");

        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn test_create_policy_rejects_name_without_filename_characters() {
        let (_dir, state) = policy_state();
        let request = policy_request("...", sample_policy_yaml());

        let err = create_policy(State(state), test_auth(), ValidatedJson(request))
            .await
            .expect_err("policy name without usable filename characters should fail");

        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn test_create_policy_rejects_filename_too_long_before_write() {
        let (dir, state) = policy_state();
        let request = policy_request("a".repeat(MAX_POLICY_ID_BYTES + 1), sample_policy_yaml());

        let err = create_policy(State(state), test_auth(), ValidatedJson(request))
            .await
            .expect_err("overlong policy filename should fail validation");

        assert!(matches!(err, ApiError::BadRequest(_)));
        assert!(
            std::fs::read_dir(dir.path())
                .expect("policy dir should exist")
                .next()
                .is_none(),
            "invalid request must not create a policy file"
        );
    }

    #[tokio::test]
    async fn test_get_policy_missing() {
        let (_dir, state) = policy_state();

        let err = get_policy(State(state), Path("missing".to_string()), test_auth())
            .await
            .expect_err("missing policy should error");

        assert!(matches!(err, ApiError::NotFound(_)));
    }

    #[tokio::test]
    async fn test_evaluate_policy_rejects_empty_scan_options() {
        let (_dir, state) = policy_state();
        let create_request = policy_request("Test Policy", sample_policy_yaml());
        let (_, Json(created)) = create_policy(
            State(state.clone()),
            test_auth(),
            ValidatedJson(create_request),
        )
        .await
        .expect("policy creation should succeed");

        let err = evaluate_policy(
            State(state),
            Path(created.id),
            test_auth(),
            ValidatedJson(PolicyEvaluationRequest {
                target: "example.com:443".to_string(),
                options: Some(Default::default()),
            }),
        )
        .await
        .expect_err("empty scan options should fail");

        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn test_evaluate_policy_maps_policy_load_failure_to_internal_error() {
        let (directory, state) = policy_state();
        let policy_path = directory.path().join("broken.yaml");
        fs::write(&policy_path, "name: [invalid").expect("broken policy should be written");

        let error = evaluate_policy(
            State(state),
            Path("broken".to_string()),
            admin_auth(),
            ValidatedJson(PolicyEvaluationRequest {
                target: "example.com:443".to_string(),
                options: None,
            }),
        )
        .await
        .expect_err("invalid stored policy should fail evaluation");

        assert!(matches!(error, ApiError::Internal(_)));
    }

    #[tokio::test]
    async fn test_evaluate_policy_rejects_invalid_common_options() {
        let (_dir, state) = policy_state();
        let create_request = policy_request("Test Policy", sample_policy_yaml());
        let (_, Json(created)) = create_policy(
            State(state.clone()),
            test_auth(),
            ValidatedJson(create_request),
        )
        .await
        .expect("policy creation should succeed");

        let err = evaluate_policy(
            State(state),
            Path(created.id),
            test_auth(),
            ValidatedJson(PolicyEvaluationRequest {
                target: "example.com:443".to_string(),
                options: Some(crate::api::models::request::ScanOptions {
                    test_protocols: true,
                    timeout_seconds: 0,
                    ..Default::default()
                }),
            }),
        )
        .await
        .expect_err("invalid scan options should fail");

        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn test_evaluate_policy_maps_runtime_invalid_input_to_bad_request() {
        let (_dir, state) = policy_state();
        let create_request = policy_request("Test Policy", sample_policy_yaml());
        let (_, Json(created)) = create_policy(
            State(state.clone()),
            test_auth(),
            ValidatedJson(create_request),
        )
        .await
        .expect("policy creation should succeed");

        let err = evaluate_policy(
            State(state),
            Path(created.id),
            test_auth(),
            ValidatedJson(PolicyEvaluationRequest {
                target: "example.com:443".to_string(),
                options: Some(crate::api::models::request::ScanOptions {
                    test_protocols: true,
                    ip: Some("not-an-ip".to_string()),
                    ..Default::default()
                }),
            }),
        )
        .await
        .expect_err("invalid IP override should fail");

        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn test_evaluate_policy_rejects_private_target() {
        let (_dir, state) = policy_state();
        let create_request = policy_request("Test Policy", sample_policy_yaml());
        let (_, Json(created)) = create_policy(
            State(state.clone()),
            test_auth(),
            ValidatedJson(create_request),
        )
        .await
        .expect("policy creation should succeed");

        let err = evaluate_policy(
            State(state),
            Path(created.id),
            test_auth(),
            ValidatedJson(PolicyEvaluationRequest {
                target: "127.0.0.1:443".to_string(),
                options: Some(crate::api::models::request::ScanOptions {
                    test_protocols: true,
                    ..Default::default()
                }),
            }),
        )
        .await
        .expect_err("private target should fail");

        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[test]
    fn parses_policy_file_metadata() {
        let content = "# Policy: Test\n# Description: Desc\n# Created: 2025-01-01T00:00:00Z\n# Enabled: false\n\nrules:\n  - test\n";
        let (name, description, _created_at, enabled, rules) =
            parse_policy_file_content("fallback".to_string(), content)
                .expect("policy content should parse");

        assert_eq!(name, "Test");
        assert_eq!(description.as_deref(), Some("Desc"));
        assert!(!enabled);
        assert!(rules.contains("rules:"));
    }

    #[test]
    fn existing_policy_path_returns_not_found_for_missing_file() {
        let dir = tempfile::tempdir().expect("policy temp dir should be created");

        std::fs::write(dir.path().join("existing.yaml"), "rules: []")
            .expect("existing policy should be written");
        let expected = std::fs::canonicalize(dir.path().join("existing.yaml"))
            .expect("existing policy path should canonicalize");
        assert_eq!(
            existing_policy_path(dir.path(), "existing").expect("existing policy should resolve"),
            expected
        );

        let err =
            existing_policy_path(dir.path(), "missing").expect_err("missing policy should error");
        assert!(matches!(err, ApiError::NotFound(_)));
    }
}
