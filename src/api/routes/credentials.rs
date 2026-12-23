use crate::api::extract::Path;
use crate::api::field_validation::{FieldValidationQuery, ValidatedJson};
use crate::api::{
    config::{ApiCredential, Permission},
    models::error::{ApiError, ApiErrorResponse},
    state::AppState,
};
use axum::{Extension, Json, extract::State, http::StatusCode};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;

const MAX_CREDENTIAL_ID_BYTES: usize = 128;

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateCredentialRequest {
    pub key_id: String,
    pub principal_id: String,
    pub tenant_id: Option<String>,
    pub permission: Permission,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct RotateCredentialRequest {
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CredentialView {
    pub key_id: String,
    pub principal_id: String,
    pub tenant_id: Option<String>,
    pub permission: Permission,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub active: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CredentialSecretResponse {
    pub credential: CredentialView,
    /// Returned only once during create/rotate; never persisted in API output.
    pub secret: String,
}

fn validate_identifier(value: &str, field: &str) -> Result<(), ApiError> {
    if value.is_empty()
        || value.len() > MAX_CREDENTIAL_ID_BYTES
        || value.chars().any(char::is_whitespace)
    {
        return Err(ApiError::BadRequest(format!(
            "{field} must be non-empty, contain no whitespace, and be at most {MAX_CREDENTIAL_ID_BYTES} bytes"
        )));
    }
    Ok(())
}

fn view(credential: ApiCredential) -> CredentialView {
    CredentialView {
        key_id: credential.key_id,
        principal_id: credential.principal_id,
        tenant_id: credential.tenant_id,
        permission: credential.permission,
        created_at: credential.created_at,
        expires_at: credential.expires_at,
        active: credential.active,
    }
}

fn map_store_error(error: crate::TlsError) -> ApiError {
    match error {
        crate::TlsError::InvalidInput { message } => ApiError::BadRequest(message),
        crate::TlsError::ConfigError { message } => ApiError::Conflict(message),
        other => ApiError::internal_with_diagnostic("credential_store", other.observability_code()),
    }
}

/// Credentials are never deleted (revocation only deactivates them), so an
/// identifier absent here cannot appear before the store call that follows.
async fn ensure_credential_exists(state: &AppState, key_id: &str) -> Result<(), ApiError> {
    if state
        .credential_store
        .list()
        .await
        .iter()
        .any(|credential| credential.key_id == key_id)
    {
        Ok(())
    } else {
        Err(ApiError::NotFound(format!("Credential {key_id} not found")))
    }
}

fn audit_credential_transition(
    event_name: &'static str,
    actor: Permission,
    credential: &ApiCredential,
) {
    let actor_permission = tracing::field::debug(&actor);
    let credential_permission = tracing::field::debug(&credential.permission);
    let tenant_scoped = credential.tenant_id.is_some();
    let message = "API credential access state changed";
    tracing::info!(
        event_name,
        actor_permission,
        credential_permission,
        tenant_scoped,
        message
    );
}

/// List credentials without exposing secret hashes.
#[utoipa::path(
    get,
    path = "/api/v1/credentials",
    tag = "credentials",
    responses(
        (status = 200, description = "Credential metadata", body = [CredentialView]),
        (status = 403, description = "The API key lacks Admin permission", body = ApiErrorResponse)
    ),
    security(("api_key" = []))
)]
pub async fn list_credentials(
    State(state): State<Arc<AppState>>,
    Extension(_auth): Extension<crate::api::middleware::AuthExtension>,
) -> Result<Json<Vec<CredentialView>>, ApiError> {
    let credentials = state.credential_store.list().await;
    Ok(Json(credentials.into_iter().map(view).collect()))
}

/// Create a credential and return its one-time plaintext secret.
#[utoipa::path(
    post,
    path = "/api/v1/credentials",
    tag = "credentials",
    params(FieldValidationQuery),
    request_body = CreateCredentialRequest,
    responses(
        (status = 201, description = "Credential created", body = CredentialSecretResponse),
        (status = 400, description = "Invalid key_id, principal_id, tenant_id or expiry", body = ApiErrorResponse),
        (status = 403, description = "The API key lacks Admin permission", body = ApiErrorResponse),
        (status = 409, description = "A credential with this key_id already exists", body = ApiErrorResponse)
    ),
    security(("api_key" = []))
)]
pub async fn create_credential(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<crate::api::middleware::AuthExtension>,
    ValidatedJson(request): ValidatedJson<CreateCredentialRequest>,
) -> Result<(StatusCode, Json<CredentialSecretResponse>), ApiError> {
    validate_identifier(&request.key_id, "key_id")?;
    validate_identifier(&request.principal_id, "principal_id")?;
    if let Some(tenant_id) = &request.tenant_id {
        validate_identifier(tenant_id, "tenant_id")?;
    }
    if request
        .expires_at
        .is_some_and(|expires_at| expires_at <= Utc::now())
    {
        return Err(ApiError::BadRequest(
            "expires_at must be in the future".to_string(),
        ));
    }

    let secret = crate::api::config::generate_secure_api_key();
    let mut credential = ApiCredential::from_secret(
        request.key_id,
        &secret,
        request.principal_id,
        request.tenant_id,
        request.permission,
    );
    credential.expires_at = request.expires_at;
    state
        .credential_store
        .insert(credential.clone())
        .await
        .map_err(map_store_error)?;
    audit_credential_transition("security.credential.created", auth.permission, &credential);

    Ok((
        StatusCode::CREATED,
        Json(CredentialSecretResponse {
            credential: view(credential),
            secret,
        }),
    ))
}

/// Rotate a credential secret. The previous secret is invalid immediately.
/// A revoked credential cannot be rotated: revocation is permanent.
#[utoipa::path(
    post,
    path = "/api/v1/credentials/{key_id}/rotate",
    tag = "credentials",
    params(("key_id" = String, Path, description = "Credential identifier"), FieldValidationQuery),
    request_body = RotateCredentialRequest,
    responses(
        (status = 200, description = "Credential rotated", body = CredentialSecretResponse),
        (status = 400, description = "Invalid expiry", body = ApiErrorResponse),
        (status = 403, description = "The API key lacks Admin permission", body = ApiErrorResponse),
        (status = 404, description = "Credential not found", body = ApiErrorResponse),
        (status = 409, description = "The credential is revoked; revocation is permanent", body = ApiErrorResponse)
    ),
    security(("api_key" = []))
)]
pub async fn rotate_credential(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<crate::api::middleware::AuthExtension>,
    Path(key_id): Path<String>,
    ValidatedJson(request): ValidatedJson<RotateCredentialRequest>,
) -> Result<Json<CredentialSecretResponse>, ApiError> {
    ensure_credential_exists(&state, &key_id).await?;
    if request
        .expires_at
        .is_some_and(|expires_at| expires_at <= Utc::now())
    {
        return Err(ApiError::BadRequest(
            "expires_at must be in the future".to_string(),
        ));
    }
    let secret = crate::api::config::generate_secure_api_key();
    let credential = state
        .credential_store
        .rotate(&key_id, &secret, request.expires_at)
        .await
        .map_err(map_store_error)?;
    // A stream ticket minted with the old secret must not outlive it.
    state.stream_tickets.discard_for_key(&key_id).await;
    audit_credential_transition("security.credential.rotated", auth.permission, &credential);
    Ok(Json(CredentialSecretResponse {
        credential: view(credential),
        secret,
    }))
}

/// Revoke a credential immediately.
#[utoipa::path(
    post,
    path = "/api/v1/credentials/{key_id}/revoke",
    tag = "credentials",
    params(("key_id" = String, Path, description = "Credential identifier")),
    responses(
        (status = 200, description = "Credential revoked", body = CredentialView),
        (status = 403, description = "The API key lacks Admin permission", body = ApiErrorResponse),
        (status = 404, description = "Credential not found", body = ApiErrorResponse),
        (status = 409, description = "Last active administrator credential", body = ApiErrorResponse)
    ),
    security(("api_key" = []))
)]
pub async fn revoke_credential(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<crate::api::middleware::AuthExtension>,
    Path(key_id): Path<String>,
) -> Result<Json<CredentialView>, ApiError> {
    ensure_credential_exists(&state, &key_id).await?;
    let credential = state
        .credential_store
        .revoke(&key_id)
        .await
        .map_err(map_store_error)?;
    audit_credential_transition("security.credential.revoked", auth.permission, &credential);
    Ok(Json(view(credential)))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{middleware::AuthExtension, test_support::build_test_state};
    use std::io::Write;
    use std::sync::{Arc, Mutex};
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

    #[test]
    fn credential_audit_events_exclude_ids_and_secret_hash() {
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(output.clone())
            .finish();
        let credential = ApiCredential {
            key_id: "sensitive-key-id".to_string(),
            secret_hash: "sensitive-secret-hash".to_string(),
            principal_id: "sensitive-principal-id".to_string(),
            tenant_id: Some("sensitive-tenant-id".to_string()),
            permission: Permission::User,
            created_at: Utc::now(),
            expires_at: None,
            active: true,
        };

        crate::test_tracing::with_subscriber(subscriber, || {
            for event_name in [
                "security.credential.created",
                "security.credential.rotated",
                "security.credential.revoked",
            ] {
                audit_credential_transition(event_name, Permission::Admin, &credential);
            }
        });
        CapturedOutputWriter(output.0.clone())
            .flush()
            .expect("captured writer flush should succeed");

        let logs = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        for event_name in [
            "security.credential.created",
            "security.credential.rotated",
            "security.credential.revoked",
        ] {
            assert!(logs.contains(event_name));
        }
        assert!(logs.contains("actor_permission=Admin"));
        assert!(logs.contains("credential_permission=User"));
        assert!(logs.contains("tenant_scoped=true"));
        assert!(!logs.contains("sensitive-key-id"));
        assert!(!logs.contains("sensitive-secret-hash"));
        assert!(!logs.contains("sensitive-principal-id"));
        assert!(!logs.contains("sensitive-tenant-id"));
    }

    #[test]
    fn unexpected_store_errors_map_to_safe_internal_diagnostics() {
        let error = map_store_error(crate::TlsError::IoError {
            source: std::io::Error::other("secret filesystem detail"),
        });

        assert!(matches!(error, ApiError::Internal(_)));
        assert!(!error.to_string().contains("secret filesystem detail"));
    }

    #[test]
    fn invalid_store_input_maps_to_bad_request() {
        let error = map_store_error(crate::TlsError::InvalidInput {
            message: "expires_at must be after the rotation time".to_string(),
        });

        assert!(matches!(error, ApiError::BadRequest(_)));
    }

    #[tokio::test]
    async fn rotating_missing_credential_is_not_found_for_both_expiry_paths() {
        let state = build_test_state();
        let auth = || {
            Extension(AuthExtension {
                permission: Permission::Admin,
                key_id: "admin-key".to_string(),
                principal_id: "admin".to_string(),
                tenant_id: None,
            })
        };

        for expires_at in [None, Some(Utc::now() + chrono::Duration::days(1))] {
            let error = rotate_credential(
                State(state.clone()),
                auth(),
                crate::api::extract::Path("missing-key".to_string()),
                ValidatedJson(RotateCredentialRequest { expires_at }),
            )
            .await
            .expect_err("rotating a missing credential should fail");

            assert!(matches!(error, ApiError::NotFound(_)));
        }
    }

    #[tokio::test]
    async fn credential_lifecycle_returns_one_time_secrets_and_updates_store() {
        let state = build_test_state();
        let auth = Extension(AuthExtension {
            permission: Permission::Admin,
            key_id: "admin-key".to_string(),
            principal_id: "admin".to_string(),
            tenant_id: None,
        });
        let (status, Json(created)) = create_credential(
            State(state.clone()),
            auth.clone(),
            ValidatedJson(CreateCredentialRequest {
                key_id: "worker-key".to_string(),
                principal_id: "worker".to_string(),
                tenant_id: Some("tenant-1".to_string()),
                permission: Permission::User,
                expires_at: Some(Utc::now() + chrono::Duration::days(1)),
            }),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::CREATED);
        assert!(!created.secret.is_empty());
        assert_eq!(created.credential.key_id, "worker-key");
        assert!(created.credential.active);

        let Json(rotated_without_expiry) = rotate_credential(
            State(state.clone()),
            auth.clone(),
            Path("worker-key".to_string()),
            ValidatedJson(RotateCredentialRequest { expires_at: None }),
        )
        .await
        .unwrap();
        assert_ne!(rotated_without_expiry.secret, created.secret);
        assert_eq!(rotated_without_expiry.credential.expires_at, None);

        let expiry = Utc::now() + chrono::Duration::days(2);
        let Json(rotated_with_expiry) = rotate_credential(
            State(state.clone()),
            auth.clone(),
            Path("worker-key".to_string()),
            ValidatedJson(RotateCredentialRequest {
                expires_at: Some(expiry),
            }),
        )
        .await
        .unwrap();
        assert_eq!(rotated_with_expiry.credential.expires_at, Some(expiry));

        let Json(revoked) =
            revoke_credential(State(state.clone()), auth, Path("worker-key".to_string()))
                .await
                .unwrap();
        assert!(!revoked.active);
        assert_eq!(state.credential_store.list().await.len(), 1);
    }

    #[tokio::test]
    async fn rotating_a_revoked_credential_is_refused_and_keeps_it_revoked() {
        let state = build_test_state();
        let auth = Extension(AuthExtension {
            permission: Permission::Admin,
            key_id: "admin-key".to_string(),
            principal_id: "admin".to_string(),
            tenant_id: None,
        });
        let (_, Json(created)) = create_credential(
            State(state.clone()),
            auth.clone(),
            ValidatedJson(CreateCredentialRequest {
                key_id: "worker-key".to_string(),
                principal_id: "worker".to_string(),
                tenant_id: None,
                permission: Permission::User,
                expires_at: None,
            }),
        )
        .await
        .unwrap();
        let Json(revoked) = revoke_credential(
            State(state.clone()),
            auth.clone(),
            Path("worker-key".to_string()),
        )
        .await
        .unwrap();
        assert!(!revoked.active);

        let error = rotate_credential(
            State(state.clone()),
            auth,
            Path("worker-key".to_string()),
            ValidatedJson(RotateCredentialRequest { expires_at: None }),
        )
        .await
        .unwrap_err();

        assert!(matches!(error, ApiError::Conflict(_)), "{error:?}");
        let stored = state.credential_store.list().await;
        assert!(!stored[0].active);
        assert!(!state.credential_store.is_key_usable("worker-key").await);
        assert!(
            state
                .credential_store
                .authenticate_key(&created.secret)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn rotation_discards_stream_tickets_minted_with_the_old_secret() {
        let state = build_test_state();
        let admin = Extension(AuthExtension {
            permission: Permission::Admin,
            key_id: "admin-key".to_string(),
            principal_id: "admin".to_string(),
            tenant_id: None,
        });
        let (status, _) = create_credential(
            State(state.clone()),
            admin.clone(),
            ValidatedJson(CreateCredentialRequest {
                key_id: "worker-key".to_string(),
                principal_id: "worker".to_string(),
                tenant_id: None,
                permission: Permission::User,
                expires_at: None,
            }),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::CREATED);
        let worker = AuthExtension {
            permission: Permission::User,
            key_id: "worker-key".to_string(),
            principal_id: "worker".to_string(),
            tenant_id: None,
        };
        let (ticket, _) = state.stream_tickets.issue("scan-1", &worker).await.unwrap();
        let (other_ticket, _) = state
            .stream_tickets
            .issue(
                "scan-1",
                &AuthExtension {
                    key_id: "other-key".to_string(),
                    ..worker.clone()
                },
            )
            .await
            .unwrap();

        let Json(rotated) = rotate_credential(
            State(state.clone()),
            admin,
            Path("worker-key".to_string()),
            ValidatedJson(RotateCredentialRequest { expires_at: None }),
        )
        .await
        .unwrap();
        assert_eq!(rotated.credential.key_id, "worker-key");

        assert!(matches!(
            state.stream_tickets.consume(&ticket, "scan-1").await,
            Err(ApiError::Unauthorized(_))
        ));
        assert!(
            state
                .stream_tickets
                .consume(&other_ticket, "scan-1")
                .await
                .is_ok(),
            "other credentials' tickets stay valid"
        );
    }

    #[tokio::test]
    async fn credential_routes_reject_invalid_identifiers_expiry_and_duplicate_ids() {
        let state = build_test_state();
        let auth = Extension(AuthExtension {
            permission: Permission::Admin,
            key_id: "admin-key".to_string(),
            principal_id: "admin".to_string(),
            tenant_id: None,
        });

        for request in [
            CreateCredentialRequest {
                key_id: "".to_string(),
                principal_id: "worker".to_string(),
                tenant_id: None,
                permission: Permission::User,
                expires_at: None,
            },
            CreateCredentialRequest {
                key_id: "worker-key".to_string(),
                principal_id: "worker name".to_string(),
                tenant_id: None,
                permission: Permission::User,
                expires_at: None,
            },
            CreateCredentialRequest {
                key_id: "worker-key".to_string(),
                principal_id: "worker".to_string(),
                tenant_id: Some("tenant id".to_string()),
                permission: Permission::User,
                expires_at: None,
            },
            CreateCredentialRequest {
                key_id: "worker-key".to_string(),
                principal_id: "worker".to_string(),
                tenant_id: Some(String::new()),
                permission: Permission::User,
                expires_at: None,
            },
            CreateCredentialRequest {
                key_id: "worker-key".to_string(),
                principal_id: "worker".to_string(),
                tenant_id: None,
                permission: Permission::User,
                expires_at: Some(Utc::now() - chrono::Duration::seconds(1)),
            },
        ] {
            assert!(matches!(
                create_credential(State(state.clone()), auth.clone(), ValidatedJson(request)).await,
                Err(ApiError::BadRequest(_))
            ));
        }

        let request = CreateCredentialRequest {
            key_id: "worker-key".to_string(),
            principal_id: "worker".to_string(),
            tenant_id: None,
            permission: Permission::User,
            expires_at: None,
        };
        let (_, Json(created)) =
            create_credential(State(state.clone()), auth.clone(), ValidatedJson(request))
                .await
                .unwrap();
        assert_eq!(created.credential.key_id, "worker-key");
        assert!(matches!(
            create_credential(
                State(state.clone()),
                auth.clone(),
                ValidatedJson(CreateCredentialRequest {
                    key_id: "worker-key".to_string(),
                    principal_id: "worker".to_string(),
                    tenant_id: None,
                    permission: Permission::User,
                    expires_at: None,
                }),
            )
            .await,
            Err(ApiError::Conflict(_))
        ));

        assert!(matches!(
            revoke_credential(State(state), auth, Path("missing-key".to_string())).await,
            Err(ApiError::NotFound(_))
        ));
    }
}
