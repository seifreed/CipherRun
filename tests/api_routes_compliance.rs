use axum::{Router, routing::get};

use cipherrun::api::routes::compliance;

mod common;

#[tokio::test]
async fn test_compliance_missing_target_returns_400() {
    let state = common::api::test_api_state();

    let app = Router::new()
        .route("/compliance/{framework}", get(compliance::check_compliance))
        .with_state(state);

    assert_eq!(
        common::api::send_status(&app, common::api::request("GET", "/compliance/pci-dss-v4")).await,
        axum::http::StatusCode::BAD_REQUEST
    );
}

/// The Python SDK's compliance example must offer exactly the frameworks the
/// API serves; it used to list a `fedramp` framework the API answers 404 for.
#[test]
fn python_sdk_compliance_example_lists_the_builtin_frameworks() {
    let example = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/sdk/python/examples/compliance_check.py"
    ))
    .expect("example should be readable");
    let list = example
        .split_once("FRAMEWORKS = [")
        .and_then(|(_, rest)| rest.split_once("\n]"))
        .map(|(list, _)| list)
        .expect("example defines FRAMEWORKS");
    let listed: Vec<&str> = list
        .lines()
        .filter_map(|line| line.trim().strip_prefix("(\""))
        .filter_map(|line| line.split_once('"').map(|(id, _)| id))
        .collect();
    let builtin: Vec<&str> = cipherrun::compliance::BuiltinFrameworkSource::list_frameworks()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert_eq!(listed, builtin);
}
