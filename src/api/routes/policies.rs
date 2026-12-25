// Policy Routes

use super::policy_extends::load_namespace_policy;
use super::policy_storage::{
    PolicyOwner, build_policy_content_with_owner, create_policy_file, policy_dir_from_state,
    policy_namespace_dir, read_policy_owner, read_policy_with_metadata, replace_policy_file,
    sanitized_policy_path,
};
use crate::api::extract::{Path, Query};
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
use crate::application::{PolicyEvaluatorPort, ScannerPort};
use axum::{Extension, Json, extract::State, http::StatusCode};
use chrono::Utc;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

const MAX_POLICY_ID_BYTES: usize = 200;

/// Selects the tenant namespace a policy request addresses.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PolicyNamespaceQuery {
    /// Tenant whose policy namespace to use. Policy IDs are unique per tenant;
    /// without this parameter the caller's own tenant is used. Only
    /// administrators may name another tenant (others get 403); an empty value
    /// selects the namespace of principals without a tenant.
    pub tenant: Option<String>,
}

/// Tenant namespace of a request: the caller's own tenant, or the one an
/// administrator names with `?tenant=`.
fn policy_namespace(
    auth: &AuthExtension,
    query: PolicyNamespaceQuery,
) -> Result<Option<String>, ApiError> {
    let Some(tenant) = query.tenant else {
        return Ok(auth.tenant_id.clone());
    };
    let tenant = Some(tenant).filter(|tenant| !tenant.is_empty());
    if tenant == auth.tenant_id || auth.permission == crate::api::config::Permission::Admin {
        Ok(tenant)
    } else {
        Err(ApiError::Forbidden(
            "Only administrators can address another tenant's policies".to_string(),
        ))
    }
}

/// A missing policy answers exactly like another principal's policy (see
/// [`authorize_policy`]), so the 404 never tells a caller whether a name is
/// taken in its namespace.
fn existing_policy_path(policy_dir: &std::path::Path, id: &str) -> Result<PathBuf, ApiError> {
    if !policy_dir.is_dir() {
        return Err(ApiError::NotFound("Policy not found".to_string()));
    }
    let policy_path = sanitized_policy_path(policy_dir, id)?;
    if !policy_path.exists() {
        return Err(ApiError::NotFound("Policy not found".to_string()));
    }

    Ok(policy_path)
}

pub(super) fn authorize_policy(
    policy_path: &std::path::Path,
    auth: &AuthExtension,
) -> Result<(), ApiError> {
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
pub(super) fn policy_id_from_request_name(name: &str) -> Result<String, ApiError> {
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
    params(FieldValidationQuery, PolicyNamespaceQuery),
    request_body = PolicyRequest,
    responses(
        (status = 200, description = "Policy updated", body = PolicyResponse),
        (status = 201, description = "Policy created", body = PolicyResponse),
        (status = 400, description = "Invalid policy", body = ApiErrorResponse),
        (status = 403, description = "The API key lacks User permission, or another tenant's namespace needs an Admin key", body = ApiErrorResponse),
        (status = 404, description = "The name belongs to another principal's policy in this namespace", body = ApiErrorResponse),
        (status = 500, description = "The policy file could not be read or written (error code `INTERNAL_ERROR`)", body = ApiErrorResponse),
        (status = 503, description = "The server has no `policy_dir` configured", body = ApiErrorResponse)
    ),
    security(
        ("api_key" = [])
    )
)]
#[cfg_attr(coverage_nightly, inline(never))]
pub async fn create_policy(
    State(state): State<Arc<AppState>>,
    Query(namespace): Query<PolicyNamespaceQuery>,
    Extension(auth): Extension<AuthExtension>,
    ValidatedJson(request): ValidatedJson<PolicyRequest>,
) -> Result<(StatusCode, Json<PolicyResponse>), ApiError> {
    let tenant_id = policy_namespace(&auth, namespace)?;
    let policy_dir = &policy_namespace_dir(policy_dir_from_state(&state)?, tenant_id.as_deref());

    let policy_id = policy_id_from_request_name(&request.name)?;
    let now = Utc::now();
    let (existed, request, created_at) = tokio::task::spawn_blocking({
        let policy_dir = policy_dir.clone();
        let policy_id = policy_id.clone();
        let auth = auth.clone();
        move || store_policy(&policy_dir, &policy_id, &auth, tenant_id, request, now)
    })
    .await
    .map_err(policy_task_failed)??;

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
        Json(present_created_policy(policy_id, request, created_at, now)),
    ))
}

/// Validates and writes a policy on a blocking thread. A new policy is created
/// atomically, so of concurrent creates exactly one gets 201 and the others
/// are handled as updates of it (owner check, then an atomic replace).
/// Returns whether the policy existed, the request and the policy's creation
/// time, which an update keeps (like Kubernetes' read-only
/// `metadata.creationTimestamp`).
fn store_policy(
    policy_dir: &std::path::Path,
    policy_id: &str,
    auth: &AuthExtension,
    tenant_id: Option<String>,
    request: PolicyRequest,
    now: chrono::DateTime<Utc>,
) -> Result<(bool, PolicyRequest, chrono::DateTime<Utc>), ApiError> {
    // Validate the rules merged over the policies they extend in this
    // namespace, as they will be evaluated, before anything is written: a
    // rejected policy leaves no namespace directory behind. The pending
    // policy is read from the request, so its path is only its identity.
    load_namespace_policy(
        policy_dir,
        auth,
        &policy_dir.join(format!("{policy_id}.yaml")),
        Some((policy_id, &request.rules)),
    )
    .map_err(|e| ApiError::BadRequest(format!("Invalid policy YAML: {}", e)))?;
    fs::create_dir_all(policy_dir).map_err(|_| {
        ApiError::internal_with_diagnostic("create_policy_directory", "filesystem_error")
    })?;
    let policy_path = sanitized_policy_path(policy_dir, policy_id)?;
    let new_owner = PolicyOwner {
        principal_id: auth.principal_id.clone(),
        tenant_id,
    };
    let content = build_policy_content_with_owner(&request, now, Some(&new_owner));
    match create_policy_file(&policy_path, &content) {
        Ok(()) => return Ok((false, request, now)),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(policy_write_failed(error)),
    }
    // The policy exists: this is an update, allowed only to its owner (or an
    // administrator), and it keeps the stored owner.
    authorize_policy(&policy_path, auth)?;
    let owner = read_policy_owner(&policy_path)?.unwrap_or(new_owner);
    let (_, _, created_at, ..) = read_policy_with_metadata(&policy_path, policy_id.to_string())?;
    let content = build_policy_content_with_owner(&request, created_at, Some(&owner));
    replace_policy_file(&policy_path, &content).map_err(policy_write_failed)?;
    Ok((true, request, created_at))
}

fn policy_write_failed(error: std::io::Error) -> ApiError {
    #[rustfmt::skip]
    tracing::warn!(event_name = "api.policy.write_failed", error_kind = ?error.kind(), "Policy file could not be written");
    ApiError::internal_with_diagnostic("write_policy_file", "filesystem_error")
}

fn policy_task_failed(error: tokio::task::JoinError) -> ApiError {
    policy_join_failed("store_policy", error)
}

fn policy_read_task_failed(error: tokio::task::JoinError) -> ApiError {
    policy_join_failed("read_policy", error)
}

/// A policy filesystem task on the blocking pool panicked or was cancelled.
fn policy_join_failed(operation: &'static str, error: tokio::task::JoinError) -> ApiError {
    #[rustfmt::skip]
    tracing::error!(event_name = "api.policy.task_failed", operation, error_type = "JoinError", panicked = error.is_panic(), "Policy filesystem task failed");
    ApiError::internal_with_diagnostic(operation, "task_failed")
}

/// Get policy
///
/// Returns details of a specific policy
#[utoipa::path(
    get,
    path = "/api/v1/policies/{id}",
    tag = "policies",
    params(
        ("id" = String, Path, description = "Policy ID"),
        PolicyNamespaceQuery
    ),
    responses(
        (status = 200, description = "Policy details", body = PolicyResponse),
        (status = 403, description = "Another tenant's namespace needs an Admin key", body = ApiErrorResponse),
        (status = 404, description = "Policy not found", body = ApiErrorResponse),
        (status = 500, description = "The policy file could not be read (error code `INTERNAL_ERROR`)", body = ApiErrorResponse),
        (status = 503, description = "The server has no `policy_dir` configured", body = ApiErrorResponse)
    ),
    security(
        ("api_key" = [])
    )
)]
#[cfg_attr(coverage_nightly, inline(never))]
pub async fn get_policy(
    State(state): State<Arc<AppState>>,
    Query(namespace): Query<PolicyNamespaceQuery>,
    Path(id): Path<String>,
    Extension(auth): Extension<AuthExtension>,
) -> Result<Json<PolicyResponse>, ApiError> {
    let tenant_id = policy_namespace(&auth, namespace)?;
    let policy_dir = policy_namespace_dir(policy_dir_from_state(&state)?, tenant_id.as_deref());
    // The policy file is read on a blocking thread, like create/update.
    let (name, description, created_at, enabled, rules_content, updated_at) =
        tokio::task::spawn_blocking({
            let id = id.clone();
            move || {
                let policy_path = existing_policy_path(&policy_dir, &id)?;
                authorize_policy(&policy_path, &auth)?;
                read_policy_with_metadata(&policy_path, id)
            }
        })
        .await
        .map_err(policy_read_task_failed)??;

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
        FieldValidationQuery,
        PolicyNamespaceQuery
    ),
    request_body = PolicyEvaluationRequest,
    responses(
        (status = 200, description = "Policy evaluation result", body = PolicyEvaluationResponse),
        (status = 400, description = "Invalid target or scan options", body = ApiErrorResponse),
        (status = 403, description = "The API key lacks User permission, or another tenant's namespace needs an Admin key", body = ApiErrorResponse),
        (status = 404, description = "Policy not found", body = ApiErrorResponse),
        (status = 409, description = "The stored policy, or a policy it extends, is missing or no longer valid", body = ApiErrorResponse),
        (status = 500, description = "The scan of the target failed for a reason other than the target itself, the policy could not be read or the evaluation failed (error code `INTERNAL_ERROR`)", body = ApiErrorResponse),
        (status = 502, description = "The target could not be resolved (error code `TARGET_DNS_FAILED`), refused the connection (`TARGET_UNREACHABLE`) or did not complete the TLS handshake (`TARGET_HANDSHAKE_FAILED`)", body = ApiErrorResponse),
        (status = 503, description = "The server has no `policy_dir` configured", body = ApiErrorResponse),
        (status = 504, description = "The target did not answer in time (error code `TARGET_TIMEOUT`)", body = ApiErrorResponse)
    ),
    security(
        ("api_key" = [])
    )
)]
#[cfg_attr(coverage_nightly, inline(never))]
pub async fn evaluate_policy(
    State(state): State<Arc<AppState>>,
    Query(namespace): Query<PolicyNamespaceQuery>,
    Path(id): Path<String>,
    Extension(auth): Extension<AuthExtension>,
    ValidatedJson(request): ValidatedJson<PolicyEvaluationRequest>,
) -> Result<Json<PolicyEvaluationResponse>, ApiError> {
    let scanner = crate::scanner::DefaultScannerPort;
    let evaluator = crate::policy::evaluator::DefaultPolicyEvaluator;

    evaluate_policy_with_services(
        State(state),
        Query(namespace),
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
    Query(namespace): Query<PolicyNamespaceQuery>,
    Path(id): Path<String>,
    Extension(auth): Extension<AuthExtension>,
    ValidatedJson(request): ValidatedJson<PolicyEvaluationRequest>,
    scanner: &dyn ScannerPort,
    evaluator: &dyn PolicyEvaluatorPort,
) -> Result<Json<PolicyEvaluationResponse>, ApiError> {
    let tenant_id = policy_namespace(&auth, namespace)?;
    let policy_dir = policy_namespace_dir(policy_dir_from_state(&state)?, tenant_id.as_deref());
    // The policy files are read on a blocking thread, like create/update.
    let policy = tokio::task::spawn_blocking({
        let id = id.clone();
        move || load_stored_policy(&policy_dir, &id, &auth)
    })
    .await
    .map_err(policy_read_task_failed)??;

    let options = with_policy_phases(
        request
            .options
            .unwrap_or_else(crate::api::models::request::ScanOptions::full),
        &policy,
    );
    // Same administrator network scope as queued scans (`worker_allowed_cidrs`).
    let scan_request = scan_request_from_target_and_options(
        &request.target,
        &options,
        &state.config.worker_allowed_cidrs,
    )?;
    let (scan_results, policy_result) =
        policy_adapter::run_policy_check(scanner, evaluator, &policy, scan_request).await?;

    let completeness = crate::api::models::response::ScanCompleteness::of(&scan_results);
    Ok(Json(present_policy_evaluation(
        id,
        policy.name,
        scan_results.target,
        &policy_result,
        completeness,
    )))
}

/// The caller's scan options plus the phases the policy's sections judge,
/// so a section is never evaluated on data its scan did not collect: a
/// rating or compliance section needs the full scan the rating and the
/// compliance endpoint run. Options that ask for no scan work stay empty and
/// are refused as before.
fn with_policy_phases(
    mut options: crate::api::models::request::ScanOptions,
    policy: &crate::policy::Policy,
) -> crate::api::models::request::ScanOptions {
    if options.has_requested_scan_work() {
        options.test_protocols |= policy.protocols.is_some();
        options.test_ciphers |= policy.ciphers.is_some();
        options.analyze_certificates |= policy.certificates.is_some();
        options.test_vulnerabilities |= policy.vulnerabilities.is_some();
        options.full_scan |= policy.rating.is_some() || policy.compliance.is_some();
    }
    options
}

/// Loads a stored policy for evaluation, with `extends` resolved now, so a
/// parent changed or removed since the policy was stored is a conflict with
/// the stored state, not a crash.
fn load_stored_policy(
    policy_dir: &std::path::Path,
    id: &str,
    auth: &AuthExtension,
) -> Result<crate::policy::Policy, ApiError> {
    let policy_path = existing_policy_path(policy_dir, id)?;
    authorize_policy(&policy_path, auth)?;
    load_namespace_policy(policy_dir, auth, &policy_path, None).map_err(|error| {
        #[rustfmt::skip]
        tracing::warn!(event_name = "api.policy.evaluation.unloadable", error_code = error.observability_code(), outcome = "conflict", "Stored policy could not be loaded for evaluation");
        ApiError::Conflict(format!("Policy {id} cannot be evaluated: {error}"))
    })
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
    use crate::api::extract::Path;
    use crate::api::jobs::{InMemoryJobQueue, ScanExecutor};
    use crate::api::middleware::AuthExtension;
    use crate::api::middleware::rate_limit::PerKeyRateLimiter;
    use crate::api::models::request::{PolicyEvaluationRequest, PolicyRequest};
    use crate::api::routes::policy_storage::parse_policy_file_content;
    use crate::api::state::{ApiStats, AppState};
    use axum::extract::State;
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
            auth_throttle: Arc::new(crate::api::middleware::AuthFailureThrottle::new(10, 300)),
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
            // The certificate phase could not complete: the policy judged
            // part of the scan, which the response says.
            let mut results = crate::scanner::ScanResults {
                target: "example.test:443".to_string(),
                ..Default::default()
            };
            results.add_failed_phase("Analyzing Certificate", "handshake failed");
            Ok(results)
        }
    }

    #[tokio::test]
    async fn test_evaluate_policy_returns_presented_success_result() {
        let (_dir, state) = policy_state();
        let (_, Json(created)) = create_policy(
            State(state.clone()),
            Query(PolicyNamespaceQuery::default()),
            test_auth(),
            ValidatedJson(policy_request("Test Policy", sample_policy_yaml())),
        )
        .await
        .expect("policy should be created");
        let evaluator = crate::policy::evaluator::DefaultPolicyEvaluator;
        let Json(response) = evaluate_policy_with_services(
            State(state),
            Query(PolicyNamespaceQuery::default()),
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
        assert!(response.incomplete);
        assert_eq!(response.failed_phases[0].phase, "Analyzing Certificate");
        assert!(response.failed_endpoints.is_empty());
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
            Query(PolicyNamespaceQuery::default()),
            test_auth(),
            ValidatedJson(policy_request("Scoped Policy", sample_policy_yaml())),
        )
        .await
        .expect("policy should be created");

        let evaluator = crate::policy::evaluator::DefaultPolicyEvaluator;
        let Json(response) = evaluate_policy_with_services(
            State(state),
            Query(PolicyNamespaceQuery::default()),
            Path(created.id),
            test_auth(),
            ValidatedJson(PolicyEvaluationRequest {
                // A private IP literal inside the scope is accepted like a
                // hostname resolving there.
                target: "10.20.1.5:443".to_string(),
                options: None,
            }),
            &ScopeCheckingPolicyScanner(allowed),
            &evaluator,
        )
        .await
        .expect("scoped scan and evaluation should return a response");

        assert_eq!(response.target, "internal.example.com:443");
        assert!(!response.incomplete);
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["incomplete"], false);
        assert!(json.get("failed_phases").is_none());
    }

    struct PhaseCheckingPolicyScanner;

    #[async_trait::async_trait]
    impl crate::application::ports::ScannerPort for PhaseCheckingPolicyScanner {
        async fn scan(
            &self,
            request: crate::application::ScanRequest,
        ) -> crate::Result<crate::scanner::ScanResults> {
            // The policy judges ciphers, certificates, vulnerabilities and the
            // rating, so its scan collects them although the caller asked only
            // for protocols.
            assert!(request.should_run_protocol_phase());
            assert!(request.should_run_cipher_phase());
            assert!(request.should_run_certificate_phase());
            assert!(request.should_run_vulnerability_phase());
            assert!(request.should_calculate_rating());
            Ok(crate::scanner::ScanResults {
                target: "example.test:443".to_string(),
                ..Default::default()
            })
        }
    }

    #[tokio::test]
    async fn test_evaluate_policy_scans_the_phases_its_sections_judge() {
        let (_dir, state) = policy_state();
        let rules = r#"
name: "Phase Policy"
version: "1.0"
ciphers:
  action: "FAIL"
  require_forward_secrecy: true
certificates:
  action: "FAIL"
  min_key_size: 2048
vulnerabilities:
  action: "FAIL"
  max_critical: 0
rating:
  action: "FAIL"
  min_grade: "A"
"#;
        let (_, Json(created)) = create_policy(
            State(state.clone()),
            Query(PolicyNamespaceQuery::default()),
            test_auth(),
            ValidatedJson(policy_request("Phase Policy", rules.trim())),
        )
        .await
        .expect("policy should be created");

        let evaluator = crate::policy::evaluator::DefaultPolicyEvaluator;
        let Json(response) = evaluate_policy_with_services(
            State(state),
            Query(PolicyNamespaceQuery::default()),
            Path(created.id),
            test_auth(),
            ValidatedJson(PolicyEvaluationRequest {
                target: "example.test:443".to_string(),
                options: Some(crate::api::models::request::ScanOptions {
                    test_protocols: true,
                    ..Default::default()
                }),
            }),
            &PhaseCheckingPolicyScanner,
            &evaluator,
        )
        .await
        .expect("scan and evaluation should return a response");

        let json = serde_json::to_string(&response).unwrap();
        assert!(!json.contains("Not Evaluated"), "{json}");
    }

    fn auth_for(principal_id: &str, permission: Permission) -> Extension<AuthExtension> {
        Extension(AuthExtension {
            permission,
            key_id: "test-key".to_string(),
            principal_id: principal_id.to_string(),
            tenant_id: Some("test-tenant".to_string()),
        })
    }

    /// Namespace directory of the `test-tenant` tenant used by the helpers.
    fn tenant_namespace(policy_dir: &std::path::Path) -> PathBuf {
        policy_namespace_dir(policy_dir, Some("test-tenant"))
    }

    /// Admin query for the namespace of principals without a tenant.
    fn root_namespace() -> Query<PolicyNamespaceQuery> {
        Query(PolicyNamespaceQuery {
            tenant: Some(String::new()),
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

        let (_, Json(created)) = create_policy(
            State(state.clone()),
            Query(PolicyNamespaceQuery::default()),
            test_auth(),
            ValidatedJson(request),
        )
        .await
        .expect("policy creation should succeed");

        let fetched = get_policy(
            State(state),
            Query(PolicyNamespaceQuery::default()),
            Path(created.id.clone()),
            test_auth(),
        )
        .await
        .expect("policy fetch should succeed")
        .0;

        assert_eq!(fetched.id, created.id);
        assert_eq!(fetched.name, "Test Policy");
        assert!(fetched.rules.contains("protocols"));
    }

    #[tokio::test]
    async fn rejected_policy_creates_no_tenant_namespace_directory() {
        let (directory, state) = policy_state();
        let namespace = tenant_namespace(directory.path());
        for (rules, expected) in [
            (
                "protocols: [not, a, map]".to_string(),
                "Invalid policy YAML",
            ),
            (
                format!("extends: base\n{}", sample_policy_yaml()),
                "was not found in this namespace",
            ),
        ] {
            let error = create_policy(
                State(state.clone()),
                Query(PolicyNamespaceQuery::default()),
                test_auth(),
                ValidatedJson(policy_request("Rejected", rules)),
            )
            .await
            .expect_err("invalid policy should be rejected");

            assert_eq!(error.status_code(), StatusCode::BAD_REQUEST);
            assert!(error.to_string().contains(expected), "{error}");
            assert!(!namespace.exists(), "rejected create left {namespace:?}");
        }
        assert!(!directory.path().join("tenants").exists());
    }

    #[tokio::test]
    async fn policy_directory_creation_failure_is_mapped_to_internal_error() {
        let directory = tempfile::tempdir().expect("temporary directory should be created");
        let policy_dir = directory.path().join("not-a-directory");
        fs::write(&policy_dir, "file").expect("policy path blocker should be created");
        let state = build_state(policy_dir);

        let error = create_policy(
            State(state),
            Query(PolicyNamespaceQuery::default()),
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
        let namespace = tenant_namespace(directory.path());
        fs::create_dir_all(&namespace).expect("tenant namespace should be created");
        let policy_path = namespace.join(format!("{policy_id}.yaml"));
        let original = "# Principal: existing-owner\n# Tenant: test-tenant\n";
        fs::write(&policy_path, original).expect("policy fixture should be written");
        // The policy is replaced by a rename inside its directory, so a
        // read-only directory is what makes the update fail.
        fs::set_permissions(&namespace, fs::Permissions::from_mode(0o500))
            .expect("policy namespace should become read-only");

        let error = create_policy(
            State(state),
            Query(PolicyNamespaceQuery::default()),
            admin_auth(),
            ValidatedJson(policy_request("ReadOnlyPolicy", sample_policy_yaml())),
        )
        .await
        .expect_err("read-only policy updates should fail");
        fs::set_permissions(&namespace, fs::Permissions::from_mode(0o700))
            .expect("policy namespace permissions should be restored");

        assert_eq!(error.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(error.error_code(), "INTERNAL_ERROR");
        assert_eq!(
            fs::read_to_string(policy_path).expect("existing policy should remain readable"),
            original,
            "failed update must not alter the existing policy"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_creates_of_one_policy_yield_exactly_one_created() {
        let (_dir, state) = policy_state();
        let creators: Vec<_> = (0..16)
            .map(|index| {
                let state = state.clone();
                tokio::spawn(async move {
                    create_policy(
                        State(state),
                        Query(PolicyNamespaceQuery::default()),
                        auth_for(&format!("principal-{index}"), Permission::User),
                        ValidatedJson(policy_request("Raced Policy", sample_policy_yaml())),
                    )
                    .await
                    .map(|(status, _)| status)
                    .map_err(|error| error.status_code())
                })
            })
            .collect();
        let mut created = 0;
        let mut rejected = 0;
        for creator in creators {
            match creator.await.expect("create task should finish") {
                Ok(StatusCode::CREATED) => created += 1,
                Err(StatusCode::NOT_FOUND) => rejected += 1,
                other => panic!("unexpected create outcome: {other:?}"),
            }
        }

        // One principal owns the policy; every other one is refused instead of
        // silently overwriting it.
        assert_eq!((created, rejected), (1, 15));
    }

    #[tokio::test]
    async fn policy_task_failure_is_an_internal_error() {
        let join_error = tokio::spawn(async { panic!("policy task panic") })
            .await
            .expect_err("the panicking task should fail");

        let (logs, _guard) = crate::test_tracing::capture_json_logs();
        let error = policy_task_failed(join_error);
        assert_eq!(error.status_code(), StatusCode::INTERNAL_SERVER_ERROR);

        let join_error = tokio::spawn(async { panic!("policy read panic") })
            .await
            .expect_err("the panicking task should fail");
        let error = policy_read_task_failed(join_error);
        assert_eq!(error.status_code(), StatusCode::INTERNAL_SERVER_ERROR);

        let logged = String::from_utf8_lossy(&logs.lock().unwrap()).into_owned();
        for operation in ["store_policy", "read_policy"] {
            assert!(
                logged
                    .lines()
                    .any(|line| line.contains("api.policy.task_failed")
                        && line.contains(&format!("\"operation\":\"{operation}\""))
                        && line.contains("\"level\":\"ERROR\"")),
                "{operation} task failure must be logged: {logged}"
            );
        }
    }

    #[tokio::test]
    async fn policy_access_is_scoped_to_owner_and_admin_updates_keep_owner() {
        let (_dir, state) = policy_state();
        let create_request = policy_request("Owned Policy", sample_policy_yaml());
        let (_, Json(created)) = create_policy(
            State(state.clone()),
            Query(PolicyNamespaceQuery::default()),
            test_auth(),
            ValidatedJson(create_request),
        )
        .await
        .expect("policy creation should succeed");

        let other = get_policy(
            State(state.clone()),
            Query(PolicyNamespaceQuery::default()),
            Path(created.id.clone()),
            auth_for("other-principal", Permission::User),
        )
        .await
        .expect_err("another principal must not read the policy");
        assert!(matches!(other, ApiError::NotFound(_)));

        let update_request = policy_request("Owned Policy", sample_policy_yaml());
        let _ = create_policy(
            State(state.clone()),
            Query(PolicyNamespaceQuery::default()),
            admin_auth(),
            ValidatedJson(update_request),
        )
        .await
        .expect("admin update should succeed");
        let _ = get_policy(
            State(state),
            Query(PolicyNamespaceQuery::default()),
            Path(created.id),
            test_auth(),
        )
        .await
        .expect("original owner must retain access after admin update");
    }

    #[tokio::test]
    async fn policy_update_keeps_its_creation_time() {
        let (_dir, state) = policy_state();
        let (status, Json(created)) = create_policy(
            State(state.clone()),
            Query(PolicyNamespaceQuery::default()),
            test_auth(),
            ValidatedJson(policy_request("Kept Policy", sample_policy_yaml())),
        )
        .await
        .expect("policy creation should succeed");
        assert_eq!(status, StatusCode::CREATED);

        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let (status, Json(updated)) = create_policy(
            State(state.clone()),
            Query(PolicyNamespaceQuery::default()),
            test_auth(),
            ValidatedJson(policy_request("Kept Policy", sample_policy_yaml())),
        )
        .await
        .expect("policy update should succeed");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(updated.created_at, created.created_at);
        assert!(updated.updated_at > created.updated_at);

        let Json(stored) = get_policy(
            State(state),
            Query(PolicyNamespaceQuery::default()),
            Path(created.id),
            test_auth(),
        )
        .await
        .expect("policy should load");
        assert_eq!(stored.created_at, created.created_at);
    }

    #[tokio::test]
    async fn admin_update_assigns_ownership_to_legacy_policy_without_owner_metadata() {
        let (directory, state) = policy_state();
        let (_, Json(created)) = create_policy(
            State(state.clone()),
            Query(PolicyNamespaceQuery::default()),
            test_auth(),
            ValidatedJson(policy_request("Legacy Policy", sample_policy_yaml())),
        )
        .await
        .expect("policy creation should succeed");
        let policy_path = tenant_namespace(directory.path()).join(format!("{}.yaml", created.id));
        let content = fs::read_to_string(&policy_path).expect("policy should be readable");
        let legacy_content = content
            .lines()
            .filter(|line| !line.starts_with("# Principal: ") && !line.starts_with("# Tenant: "))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&policy_path, legacy_content).expect("legacy policy should be written");

        let (_, Json(_)) = create_policy(
            State(state.clone()),
            Query(PolicyNamespaceQuery::default()),
            admin_auth(),
            ValidatedJson(policy_request("Legacy Policy", sample_policy_yaml())),
        )
        .await
        .expect("admin should update a legacy policy");

        let Json(_) = get_policy(
            State(state.clone()),
            Query(PolicyNamespaceQuery::default()),
            Path(created.id.clone()),
            auth_for("admin-principal", Permission::User),
        )
        .await
        .expect("admin updater should become the legacy policy owner");
        let old_owner = get_policy(
            State(state),
            Query(PolicyNamespaceQuery::default()),
            Path(created.id),
            test_auth(),
        )
        .await
        .expect_err("the prior owner should not retain access after fallback ownership");
        assert!(matches!(old_owner, ApiError::NotFound(_)));
    }

    #[tokio::test]
    async fn test_create_policy_invalid_yaml() {
        let (_dir, state) = policy_state();
        let request = policy_request("Broken Policy", "not: [valid");

        let err = create_policy(
            State(state),
            Query(PolicyNamespaceQuery::default()),
            test_auth(),
            ValidatedJson(request),
        )
        .await
        .expect_err("invalid policy should error");

        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn test_create_policy_rejects_empty_request_name() {
        let (_dir, state) = policy_state();
        let request = policy_request(" \t ", sample_policy_yaml());

        let err = create_policy(
            State(state),
            Query(PolicyNamespaceQuery::default()),
            test_auth(),
            ValidatedJson(request),
        )
        .await
        .expect_err("empty request name should fail");

        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn test_create_policy_rejects_name_without_filename_characters() {
        let (_dir, state) = policy_state();
        let request = policy_request("...", sample_policy_yaml());

        let err = create_policy(
            State(state),
            Query(PolicyNamespaceQuery::default()),
            test_auth(),
            ValidatedJson(request),
        )
        .await
        .expect_err("policy name without usable filename characters should fail");

        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn test_create_policy_rejects_filename_too_long_before_write() {
        let (dir, state) = policy_state();
        let request = policy_request("a".repeat(MAX_POLICY_ID_BYTES + 1), sample_policy_yaml());

        let err = create_policy(
            State(state),
            Query(PolicyNamespaceQuery::default()),
            test_auth(),
            ValidatedJson(request),
        )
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

        let err = get_policy(
            State(state),
            Query(PolicyNamespaceQuery::default()),
            Path("missing".to_string()),
            test_auth(),
        )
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
            Query(PolicyNamespaceQuery::default()),
            test_auth(),
            ValidatedJson(create_request),
        )
        .await
        .expect("policy creation should succeed");

        let err = evaluate_policy(
            State(state),
            Query(PolicyNamespaceQuery::default()),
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
    async fn test_evaluate_policy_maps_policy_load_failure_to_conflict() {
        let (directory, state) = policy_state();
        let policy_path = directory.path().join("broken.yaml");
        fs::write(&policy_path, "name: [invalid").expect("broken policy should be written");

        let error = evaluate_policy(
            State(state),
            root_namespace(),
            Path("broken".to_string()),
            admin_auth(),
            ValidatedJson(PolicyEvaluationRequest {
                target: "example.com:443".to_string(),
                options: None,
            }),
        )
        .await
        .expect_err("invalid stored policy should fail evaluation");

        assert_eq!(error.status_code(), StatusCode::CONFLICT);
        assert!(
            error
                .to_string()
                .contains("Policy broken cannot be evaluated")
        );
    }

    #[tokio::test]
    async fn test_evaluate_policy_rejects_invalid_common_options() {
        let (_dir, state) = policy_state();
        let create_request = policy_request("Test Policy", sample_policy_yaml());
        let (_, Json(created)) = create_policy(
            State(state.clone()),
            Query(PolicyNamespaceQuery::default()),
            test_auth(),
            ValidatedJson(create_request),
        )
        .await
        .expect("policy creation should succeed");

        let err = evaluate_policy(
            State(state),
            Query(PolicyNamespaceQuery::default()),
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
            Query(PolicyNamespaceQuery::default()),
            test_auth(),
            ValidatedJson(create_request),
        )
        .await
        .expect("policy creation should succeed");

        let err = evaluate_policy(
            State(state),
            Query(PolicyNamespaceQuery::default()),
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
            Query(PolicyNamespaceQuery::default()),
            test_auth(),
            ValidatedJson(create_request),
        )
        .await
        .expect("policy creation should succeed");

        let err = evaluate_policy(
            State(state),
            Query(PolicyNamespaceQuery::default()),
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

    fn tenant_auth(principal_id: &str, tenant_id: &str) -> Extension<AuthExtension> {
        Extension(AuthExtension {
            permission: Permission::User,
            key_id: format!("{principal_id}-key"),
            principal_id: principal_id.to_string(),
            tenant_id: Some(tenant_id.to_string()),
        })
    }

    fn for_tenant(tenant: &str) -> Query<PolicyNamespaceQuery> {
        Query(PolicyNamespaceQuery {
            tenant: Some(tenant.to_string()),
        })
    }

    fn tenant_policy_request(description: &str) -> PolicyRequest {
        PolicyRequest {
            description: Some(description.to_string()),
            ..policy_request("pci", sample_policy_yaml())
        }
    }

    #[tokio::test]
    async fn policy_ids_are_namespaced_per_tenant() {
        let (_dir, state) = policy_state();
        let alice = || tenant_auth("alice", "tenant-a");
        let bob = || tenant_auth("bob", "tenant-b");
        let carol = || {
            Extension(AuthExtension {
                tenant_id: None,
                ..tenant_auth("carol", "unused").0
            })
        };

        for (auth, description) in [
            (alice(), "policy of tenant A"),
            (bob(), "policy of tenant B"),
            (carol(), "policy without a tenant"),
        ] {
            let (status, Json(created)) = create_policy(
                State(state.clone()),
                Query(PolicyNamespaceQuery::default()),
                auth,
                ValidatedJson(tenant_policy_request(description)),
            )
            .await
            .expect("every tenant can create its own policy named pci");
            assert_eq!(status, StatusCode::CREATED);
            assert_eq!(created.id, "pci");
        }

        for (auth, expected) in [
            (alice(), "policy of tenant A"),
            (bob(), "policy of tenant B"),
            (carol(), "policy without a tenant"),
        ] {
            let Json(policy) = get_policy(
                State(state.clone()),
                Query(PolicyNamespaceQuery::default()),
                Path("pci".to_string()),
                auth.clone(),
            )
            .await
            .expect("each tenant reads its own pci policy");
            assert_eq!(policy.description.as_deref(), Some(expected));

            let evaluator = crate::policy::evaluator::DefaultPolicyEvaluator;
            let Json(evaluation) = evaluate_policy_with_services(
                State(state.clone()),
                Query(PolicyNamespaceQuery::default()),
                Path("pci".to_string()),
                auth,
                ValidatedJson(PolicyEvaluationRequest {
                    target: "example.test:443".to_string(),
                    options: None,
                }),
                &SuccessfulPolicyScanner,
                &evaluator,
            )
            .await
            .expect("each tenant evaluates its own pci policy");
            assert_eq!(evaluation.policy_id, "pci");
        }

        // Re-posting updates only the caller's own policy.
        let (status, _) = create_policy(
            State(state.clone()),
            Query(PolicyNamespaceQuery::default()),
            bob(),
            ValidatedJson(tenant_policy_request("tenant B, updated")),
        )
        .await
        .expect("tenant B updates its policy");
        assert_eq!(status, StatusCode::OK);
        let Json(policy) = get_policy(
            State(state.clone()),
            Query(PolicyNamespaceQuery::default()),
            Path("pci".to_string()),
            alice(),
        )
        .await
        .expect("tenant A policy is untouched");
        assert_eq!(policy.description.as_deref(), Some("policy of tenant A"));

        // Naming another tenant is reserved to administrators; naming one's
        // own tenant is allowed.
        let error = get_policy(
            State(state.clone()),
            for_tenant("tenant-a"),
            Path("pci".to_string()),
            bob(),
        )
        .await
        .expect_err("tenant B cannot read tenant A's namespace");
        assert!(matches!(error, ApiError::Forbidden(_)));
        let error = create_policy(
            State(state.clone()),
            for_tenant("tenant-a"),
            bob(),
            ValidatedJson(tenant_policy_request("hijack")),
        )
        .await
        .expect_err("tenant B cannot write tenant A's namespace");
        assert!(matches!(error, ApiError::Forbidden(_)));
        let Json(own) = get_policy(
            State(state.clone()),
            for_tenant("tenant-b"),
            Path("pci".to_string()),
            bob(),
        )
        .await
        .expect("naming one's own tenant is allowed");
        assert_eq!(own.description.as_deref(), Some("tenant B, updated"));

        // Administrators manage each tenant's namespace explicitly.
        for (query, expected) in [
            (for_tenant("tenant-a"), "policy of tenant A"),
            (for_tenant("tenant-b"), "tenant B, updated"),
            (root_namespace(), "policy without a tenant"),
        ] {
            let Json(policy) = get_policy(
                State(state.clone()),
                query,
                Path("pci".to_string()),
                admin_auth(),
            )
            .await
            .expect("admins read any tenant's policy");
            assert_eq!(policy.description.as_deref(), Some(expected));
        }
        let error = get_policy(
            State(state),
            for_tenant("tenant-c"),
            Path("pci".to_string()),
            admin_auth(),
        )
        .await
        .expect_err("a tenant without policies has an empty namespace");
        assert!(matches!(error, ApiError::NotFound(_)));
    }

    #[tokio::test]
    async fn startup_moves_legacy_tenant_policies_into_their_namespace() {
        let directory = tempfile::tempdir().expect("policy dir");
        let legacy = format!(
            "# Policy: pci\n# Description: legacy\n# Created: 2025-01-01T00:00:00+00:00\n# Enabled: true\n# Principal: test-principal\n# Tenant: test-tenant\n\n{}\n",
            sample_policy_yaml()
        );
        fs::write(directory.path().join("pci.yaml"), legacy).expect("legacy policy");

        let state = Arc::new(
            AppState::new(ApiConfig {
                policy_dir: Some(directory.path().to_path_buf()),
                ..ApiConfig::default()
            })
            .expect("state builds"),
        );

        assert!(!directory.path().join("pci.yaml").exists());
        let Json(policy) = get_policy(
            State(state.clone()),
            Query(PolicyNamespaceQuery::default()),
            Path("pci".to_string()),
            test_auth(),
        )
        .await
        .expect("the owner keeps access to a migrated policy");
        assert_eq!(policy.description.as_deref(), Some("legacy"));

        let (status, _) = create_policy(
            State(state),
            Query(PolicyNamespaceQuery::default()),
            tenant_auth("bob", "tenant-b"),
            ValidatedJson(tenant_policy_request("tenant B")),
        )
        .await
        .expect("another tenant can now use the same name");
        assert_eq!(status, StatusCode::CREATED);
    }
}
