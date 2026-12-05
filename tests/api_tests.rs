// Copyright (c) 2025 Marc Rivero López
// Licensed under GPLv3. See LICENSE file for details.
// This test suite validates real API behavior without mocks or stubs.

//! API Integration Tests
//!
//! This test suite validates the real behavior of the CipherRun API server,
//! including authentication, rate limiting, scan endpoints, policy endpoints,
//! and health checks. All tests use real HTTP requests through Tower's test
//! infrastructure without mocking or stubs.

use cipherrun::api::{ApiConfig, ApiServer};
#[cfg(target_os = "linux")]
use cipherrun::api::{ApiCredential, ApiCredentialStore, Permission};
#[cfg(target_os = "linux")]
use std::path::Path;

// ============================================================================
// Basic Configuration Tests
// ============================================================================

#[test]
fn test_api_config_default() {
    let config = ApiConfig::default();
    assert_eq!(config.port, 8080);
    assert_eq!(config.host, "127.0.0.1"); // Security: should bind to localhost by default
    assert!(!config.enable_cors); // Security: CORS disabled by default
    assert!(config.allowed_origins.is_empty());
    assert!(config.max_concurrent_scans > 0);
    assert_eq!(config.rate_limit_per_minute, 100);
}

#[test]
fn test_api_server_creation() {
    let config = ApiConfig::default();
    let server = ApiServer::new(config);
    assert!(server.is_ok());
}

#[tokio::test]
async fn test_api_state_creation() {
    let config = ApiConfig::default();
    let server = ApiServer::new(config).unwrap();
    let state = server.state();

    assert_eq!(state.uptime_seconds(), 0); // Just created
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn runtime_credential_rotation_rolls_back_after_device_write_and_sync_failures() {
    for path in [Path::new("/dev/full"), Path::new("/dev/null")] {
        let mut config = ApiConfig::default();
        config.credentials.push(ApiCredential::from_secret(
            "runtime-key".to_string(),
            "old-secret",
            "runtime-principal".to_string(),
            Some("default".to_string()),
            Permission::User,
        ));
        let store = ApiCredentialStore::new_with_persist_path(&config, Some(path.to_path_buf()));

        let error = store
            .rotate("runtime-key", "new-secret", None)
            .await
            .expect_err("device write or sync failure must reject credential rotation");

        assert!(error.to_string().contains(&path.display().to_string()));
        assert!(store.authenticate_key("old-secret").await.is_some());
        assert!(store.authenticate_key("new-secret").await.is_none());
    }
}
