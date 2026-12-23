//! Policy `extends` through the production API router: references resolve
//! to policy IDs of the caller's own namespace, with the same deep merge as
//! `--policy` files, and never to another tenant, principal or path.

mod common;

use axum::Router;
use axum::http::StatusCode;
use cipherrun::api::ApiServer;
use cipherrun::api::config::{ApiConfig, ApiCredential, Permission};
use serde_json::{Value, json};

fn credential(
    key: &str,
    principal: &str,
    tenant: Option<&str>,
    permission: Permission,
) -> ApiCredential {
    ApiCredential::from_secret(
        format!("{key}-id"),
        key,
        principal.to_string(),
        tenant.map(str::to_string),
        permission,
    )
}

fn app(policy_dir: &std::path::Path) -> Router {
    let mut config = ApiConfig::default();
    config.api_keys.clear();
    config.credentials = vec![
        credential("admin-secret", "admin", None, Permission::Admin),
        credential("a1-secret", "alice", Some("tenant-a"), Permission::User),
        credential("a2-secret", "bob", Some("tenant-a"), Permission::User),
        credential("b-secret", "alice", Some("tenant-b"), Permission::User),
        credential("root-secret", "carol", None, Permission::User),
    ];
    config.rate_limit_per_minute = 1000;
    config.policy_dir = Some(policy_dir.to_path_buf());
    ApiServer::new(config)
        .expect("production API server should build")
        .router()
        .expect("production router should build")
}

const PARENT: &str = "name: Parent\nversion: \"1\"\nprotocols:\n  action: FAIL\n  required: [TLS1.2]\n  prohibited: [SSLv3]\n";

async fn put_policy(app: &Router, key: &str, name: &str, rules: &str) -> (StatusCode, Value) {
    common::api::send_json(
        app,
        "POST",
        "/api/v1/policies",
        Some(key),
        Some(json!({ "name": name, "rules": rules })),
    )
    .await
}

async fn evaluate(app: &Router, key: &str, id: &str) -> (StatusCode, Value) {
    // An empty target is refused only after the policy has loaded, so a 400
    // here proves the stored policy and its parents resolved.
    common::api::send_json(
        app,
        "POST",
        &format!("/api/v1/policies/{id}/evaluate"),
        Some(key),
        Some(json!({ "target": "" })),
    )
    .await
}

fn message(body: &Value) -> String {
    body["message"].as_str().unwrap_or_default().to_string()
}

fn tenant_dir(policy_dir: &std::path::Path, tenant: &str) -> std::path::PathBuf {
    policy_dir
        .join("tenants")
        .join(hex::encode(openssl::sha::sha256(tenant.as_bytes())))
}

#[tokio::test]
async fn child_policy_inherits_sections_from_a_parent_in_its_namespace() {
    let dir = tempfile::tempdir().expect("policy dir");
    let app = app(dir.path());

    assert_eq!(
        put_policy(&app, "a1-secret", "base", PARENT).await.0,
        StatusCode::CREATED
    );
    // The child's section has no `action`: valid only once merged over base.
    let child = "extends: base\nname: Child\nversion: \"1\"\nprotocols:\n  prohibited: [TLS1.0]\n";
    let (status, body) = put_policy(&app, "a1-secret", "child", child).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    // `base.yaml`, the stored file name, names the same policy.
    let legacy = child.replace("extends: base", "extends: base.yaml");
    assert_eq!(
        put_policy(&app, "a1-secret", "legacy", &legacy).await.0,
        StatusCode::CREATED
    );

    let (status, body) = evaluate(&app, "a1-secret", "child").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "BAD_REQUEST");

    // A parent removed after the child was stored is reported as a conflict
    // with the stored state, naming the missing parent.
    std::fs::remove_file(tenant_dir(dir.path(), "tenant-a").join("base.yaml"))
        .expect("remove parent");
    let (status, body) = evaluate(&app, "a1-secret", "child").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(
        message(&body).contains("extended policy 'base' was not found"),
        "{body}"
    );
    assert!(
        !message(&body).contains(&dir.path().display().to_string()),
        "{body}"
    );
}

#[tokio::test]
async fn extends_never_reaches_paths_other_tenants_or_other_principals() {
    let dir = tempfile::tempdir().expect("policy dir");
    let app = app(dir.path());
    assert_eq!(
        put_policy(&app, "a1-secret", "secret", PARENT).await.0,
        StatusCode::CREATED
    );
    let tenant_a = tenant_dir(dir.path(), "tenant-a");
    let tenant_a_hash = tenant_a.file_name().unwrap().to_string_lossy().to_string();

    let child = |reference: &str| {
        format!(
            "extends: \"{reference}\"\nname: Child\nversion: \"1\"\nprotocols:\n  action: WARN\n  prohibited: [TLS1.0]\n"
        )
    };
    // Paths, traversal and IDs that are not in the caller's namespace.
    for (key, reference) in [
        (
            "root-secret",
            format!("tenants/{tenant_a_hash}/secret.yaml"),
        ),
        ("root-secret", "/etc/passwd".to_string()),
        ("a1-secret", "../secret".to_string()),
        ("a1-secret", "./secret".to_string()),
        ("a1-secret", "Secret".to_string()),
    ] {
        let (status, body) = put_policy(&app, key, "child", &child(&reference)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{reference}: {body}");
        assert!(
            message(&body).contains("Invalid policy extends reference"),
            "{body}"
        );
    }
    // Tenant B has no `secret`; bob may not read alice's even in tenant A.
    for key in ["b-secret", "a2-secret"] {
        let (status, body) = put_policy(&app, key, "child", &child("secret")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{key}: {body}");
        assert!(
            message(&body).contains("extended policy 'secret' was not found"),
            "{body}"
        );
    }

    // A stored policy that reaches into another tenant (written before this
    // was enforced) is not resolved at evaluation either.
    std::fs::write(
        dir.path().join("probe.yaml"),
        format!(
            "# Principal: carol\n# Tenant: none\n{}",
            child(&format!("tenants/{tenant_a_hash}/secret.yaml"))
        ),
    )
    .expect("legacy cross-tenant policy");
    let (status, body) = evaluate(&app, "root-secret", "probe").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(
        message(&body).contains("Invalid policy extends reference"),
        "{body}"
    );
}

#[tokio::test]
async fn extends_cycles_and_updates_are_checked_against_the_new_rules() {
    let dir = tempfile::tempdir().expect("policy dir");
    let app = app(dir.path());
    assert_eq!(
        put_policy(&app, "a1-secret", "base", PARENT).await.0,
        StatusCode::CREATED
    );
    let child = "extends: base\nname: Child\nversion: \"1\"\nprotocols:\n  prohibited: [TLS1.0]\n";
    assert_eq!(
        put_policy(&app, "a1-secret", "child", child).await.0,
        StatusCode::CREATED
    );

    // Updating base to extend its own child closes a cycle.
    let looping = format!("extends: child\n{PARENT}");
    let (status, body) = put_policy(&app, "a1-secret", "base", &looping).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        message(&body).contains("cycle detected: base -> child -> base"),
        "{body}"
    );
    let (status, body) = put_policy(
        &app,
        "a1-secret",
        "self",
        &format!("extends: self\n{PARENT}"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        message(&body).contains("cycle detected: self -> self"),
        "{body}"
    );

    // An administrator updating alice's child resolves it in her namespace.
    let (status, body) = common::api::send_json(
        &app,
        "POST",
        "/api/v1/policies?tenant=tenant-a",
        Some("admin-secret"),
        Some(json!({ "name": "child", "rules": child })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}
