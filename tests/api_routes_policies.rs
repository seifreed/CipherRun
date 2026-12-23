use axum::{
    Extension, Router,
    routing::{get, post},
};

use cipherrun::api::models::request::{PolicyEvaluationRequest, PolicyRequest};
use cipherrun::api::routes::policies;
use cipherrun::api::{Permission, middleware::AuthExtension};
use std::sync::Arc;

mod common;

fn test_auth() -> Extension<AuthExtension> {
    Extension(AuthExtension {
        permission: Permission::Admin,
        key_id: "test-admin".to_string(),
        principal_id: "test-admin".to_string(),
        tenant_id: None,
    })
}

#[tokio::test]
async fn test_create_policy_returns_created() {
    let policy_dir = std::env::temp_dir().join("cipherrun_policy_tests_http_created");
    let _ = std::fs::remove_dir_all(&policy_dir);

    let mut state = common::api::test_api_state_owned();
    state.policy_dir = Some(policy_dir.clone());

    let app = Router::new()
        .route("/policies", post(policies::create_policy))
        .layer(test_auth())
        .with_state(Arc::new(state));

    let request = PolicyRequest {
        name: "Created Policy".to_string(),
        description: None,
        rules: "name: \"Test Policy\"\nversion: \"1.0\"\nprotocols:\n  action: \"FAIL\"\n  required:\n    - \"TLS1.2\"".to_string(),
        enabled: true,
    };

    assert_eq!(
        common::api::send_status(
            &app,
            common::api::json_request("POST", "/policies", &request)
        )
        .await,
        axum::http::StatusCode::CREATED
    );

    let _ = std::fs::remove_dir_all(&policy_dir);
}

#[tokio::test]
async fn test_policies_no_policy_dir_returns_503() {
    let state = common::api::test_api_state();

    let app = Router::new()
        .route("/policies", post(policies::create_policy))
        .route("/policies/{id}", get(policies::get_policy))
        .route("/policies/{id}/evaluate", post(policies::evaluate_policy))
        .layer(test_auth())
        .with_state(state);

    let request = PolicyRequest {
        name: "Test".to_string(),
        description: None,
        rules: "rules: []".to_string(),
        enabled: true,
    };

    // Unconfigured policy storage is a deliberate deployment state, so these
    // endpoints report Service Unavailable rather than Internal Server Error.
    assert_eq!(
        common::api::send_status(
            &app,
            common::api::json_request("POST", "/policies", &request)
        )
        .await,
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        common::api::send_status(&app, common::api::request("GET", "/policies/test")).await,
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );

    let eval_request = PolicyEvaluationRequest {
        target: "example.com:443".to_string(),
        options: Default::default(),
    };
    assert_eq!(
        common::api::send_status(
            &app,
            common::api::json_request("POST", "/policies/test/evaluate", &eval_request)
        )
        .await,
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
}

fn tenant_app(state: Arc<cipherrun::api::state::AppState>, tenant: &str) -> Router {
    Router::new()
        .route("/policies", post(policies::create_policy))
        .route("/policies/{id}", get(policies::get_policy))
        .layer(Extension(AuthExtension {
            permission: Permission::User,
            key_id: format!("{tenant}-key"),
            principal_id: format!("{tenant}-user"),
            tenant_id: Some(tenant.to_string()),
        }))
        .with_state(state)
}

#[tokio::test]
async fn test_two_tenants_can_each_create_a_policy_with_the_same_name() {
    let policy_dir = tempfile::tempdir().expect("policy dir");
    let mut state = common::api::test_api_state_owned();
    state.policy_dir = Some(policy_dir.path().to_path_buf());
    let state = Arc::new(state);
    let request = PolicyRequest {
        name: "pci".to_string(),
        description: None,
        rules: "name: \"PCI\"\nversion: \"1.0\"\nprotocols:\n  action: \"FAIL\"\n  required:\n    - \"TLS1.2\"".to_string(),
        enabled: true,
    };

    for tenant in ["tenant-a", "tenant-b"] {
        let app = tenant_app(state.clone(), tenant);
        assert_eq!(
            common::api::send_status(
                &app,
                common::api::json_request("POST", "/policies?fieldValidation=Strict", &request)
            )
            .await,
            axum::http::StatusCode::CREATED,
            "{tenant} gets its own pci policy"
        );
        assert_eq!(
            common::api::send_status(&app, common::api::request("GET", "/policies/pci")).await,
            axum::http::StatusCode::OK
        );
    }

    let tenant_b = tenant_app(state, "tenant-b");
    assert_eq!(
        common::api::send_status(
            &tenant_b,
            common::api::request("GET", "/policies/pci?tenant=tenant-a")
        )
        .await,
        axum::http::StatusCode::FORBIDDEN
    );
}

fn principal_app(state: Arc<cipherrun::api::state::AppState>, principal: &str) -> Router {
    Router::new()
        .route("/policies", post(policies::create_policy))
        .route("/policies/{id}", get(policies::get_policy))
        .route("/policies/{id}/evaluate", post(policies::evaluate_policy))
        .layer(Extension(AuthExtension {
            permission: Permission::User,
            key_id: format!("{principal}-key"),
            principal_id: principal.to_string(),
            tenant_id: Some("tenant-a".to_string()),
        }))
        .with_state(state)
}

#[tokio::test]
async fn another_principals_policy_answers_exactly_like_a_missing_policy() {
    let policy_dir = tempfile::tempdir().expect("policy dir");
    let mut state = common::api::test_api_state_owned();
    state.policy_dir = Some(policy_dir.path().to_path_buf());
    let state = Arc::new(state);
    let request = PolicyRequest {
        name: "private-gate".to_string(),
        description: None,
        rules: "name: \"Gate\"\nversion: \"1.0\"\nprotocols:\n  action: \"FAIL\"\n  required:\n    - \"TLS1.2\"".to_string(),
        enabled: true,
    };
    let alice = principal_app(state.clone(), "alice");
    assert_eq!(
        common::api::send_status(
            &alice,
            common::api::json_request("POST", "/policies", &request)
        )
        .await,
        axum::http::StatusCode::CREATED
    );

    let bob = principal_app(state, "bob");
    for (method, path) in [
        ("GET", "/policies/{id}"),
        ("POST", "/policies/{id}/evaluate"),
    ] {
        let body = (method == "POST").then(|| serde_json::json!({"target": "example.com"}));
        let foreign = common::api::send_json(
            &bob,
            method,
            &path.replace("{id}", "private-gate"),
            None,
            body.clone(),
        )
        .await;
        let missing = common::api::send_json(
            &bob,
            method,
            &path.replace("{id}", "no-such-gate"),
            None,
            body,
        )
        .await;
        assert_eq!(
            foreign.0,
            axum::http::StatusCode::NOT_FOUND,
            "{method} {path}"
        );
        assert_eq!(
            foreign, missing,
            "{method} {path} must not reveal the policy"
        );
    }
}

#[tokio::test]
async fn a_tenant_named_none_can_read_and_update_its_policy() {
    let policy_dir = tempfile::tempdir().expect("policy dir");
    let mut state = common::api::test_api_state_owned();
    state.policy_dir = Some(policy_dir.path().to_path_buf());
    let app = tenant_app(Arc::new(state), "none");
    let request = PolicyRequest {
        name: "pci".to_string(),
        description: None,
        rules: "name: \"PCI\"\nversion: \"1.0\"\nprotocols:\n  action: \"FAIL\"\n  required:\n    - \"TLS1.2\"".to_string(),
        enabled: true,
    };
    for expected in [axum::http::StatusCode::CREATED, axum::http::StatusCode::OK] {
        assert_eq!(
            common::api::send_status(
                &app,
                common::api::json_request("POST", "/policies", &request)
            )
            .await,
            expected
        );
    }
    assert_eq!(
        common::api::send_status(&app, common::api::request("GET", "/policies/pci")).await,
        axum::http::StatusCode::OK
    );
}
