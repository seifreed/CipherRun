// API Configuration

pub use super::contract::{JobBackend, Permission};
use crate::Result;
use crate::error::TlsError;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;

const MAX_API_CONFIG_BYTES: u64 = 1024 * 1024;

fn serialize_example_config(config: &impl Serialize) -> Result<String> {
    toml::to_string_pretty(config).map_err(|error| TlsError::ConfigError {
        message: format!("Failed to serialize API config: {error}"),
    })
}

/// Unknown keys are rejected: a misspelled key (`worker_allowed_cidr`) would
/// otherwise leave the setting it names at its default without a word.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiConfig {
    /// Server host address
    pub host: String,

    /// Server port
    pub port: u16,

    /// Maximum concurrent scans
    pub max_concurrent_scans: usize,

    /// Run an in-process scan executor. Disable when external workers share
    /// the configured database-backed queue.
    #[serde(default = "default_true")]
    pub local_executor: bool,

    /// Plaintext API keys for programmatic embedding and tests only.
    /// This field is never read from or written to configuration files.
    #[serde(skip)]
    pub api_keys: HashMap<String, Permission>,

    /// Hashed credentials loaded from configuration files.
    #[serde(default)]
    pub credentials: Vec<ApiCredential>,

    /// Enable CORS
    pub enable_cors: bool,

    /// Browser origins allowed when CORS is enabled
    #[serde(default)]
    pub allowed_origins: Vec<String>,

    /// Rate limit per minute per API key
    pub rate_limit_per_minute: u32,

    /// Failed authentications (401 answers) one client address may cause
    /// within `auth_failure_window_seconds` before its requests are answered
    /// with 429 for that long. Counted per IPv4 address or IPv6 /64, after
    /// `trusted_proxy_cidrs` resolution. `0` disables the throttle.
    #[serde(default = "default_auth_failure_limit")]
    pub auth_failure_limit: u32,

    /// Window in which failed authentications are counted, and how long a
    /// client address that reached `auth_failure_limit` stays throttled.
    #[serde(default = "default_auth_failure_window_seconds")]
    pub auth_failure_window_seconds: u64,

    /// Maximum request body size in bytes
    pub max_body_size: usize,

    /// Request timeout in seconds
    pub request_timeout_seconds: u64,

    /// WebSocket ping interval in seconds
    pub ws_ping_interval_seconds: u64,

    /// Job queue capacity
    pub job_queue_capacity: usize,

    /// Directory for durable standalone job storage. Memory-only when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_storage_dir: Option<PathBuf>,

    /// Job backend. `database` uses the API's configured SQLite/PostgreSQL pool.
    #[serde(default)]
    pub job_backend: JobBackend,

    /// Retention time for completed, failed, and cancelled jobs.
    #[serde(default = "default_job_retention_seconds")]
    pub job_retention_seconds: u64,

    /// Seconds a stopping executor (API server or worker) waits for running
    /// scans after SIGTERM/SIGINT before it cancels them and returns their
    /// jobs to the queue without spending an attempt. `0` releases them at
    /// once. The API server also closes HTTP connections still open when
    /// this grace period ends.
    #[serde(default = "default_shutdown_grace_seconds")]
    pub shutdown_grace_seconds: u64,

    /// Longest one scan attempt may run. A scan still running after this is
    /// cancelled and the attempt fails with a timeout, which is retried.
    #[serde(default = "default_max_scan_duration_seconds")]
    pub max_scan_duration_seconds: u64,

    /// File containing the HMAC secret used to sign scan webhooks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_signing_secret_file: Option<PathBuf>,

    /// Accept scan webhook URLs that are loopback IP literals
    /// (`http://127.0.0.1:<port>/`, `http://[::1]:<port>/`). Off by default:
    /// any API key holder could otherwise make the server send signed POSTs
    /// to local services. Enable only for local development and tests.
    #[serde(default)]
    pub allow_loopback_webhooks: bool,

    /// PEM certificate chain for native API HTTPS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_file: Option<PathBuf>,

    /// PEM private key for native API HTTPS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key_file: Option<PathBuf>,

    /// Optional PEM CA bundle used to require client certificates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_ca_file: Option<PathBuf>,

    /// CIDR scopes that API workers may scan after DNS resolution.
    #[serde(default)]
    pub worker_allowed_cidrs: Vec<ipnetwork::IpNetwork>,

    /// Proxies allowed to supply X-Forwarded-For client addresses.
    #[serde(default)]
    pub trusted_proxy_cidrs: Vec<ipnetwork::IpNetwork>,

    /// Enable Swagger UI
    pub enable_swagger: bool,

    /// Directory where named scan policies are stored. When unset, the policy
    /// management endpoints (`/policies`) report 503 Service Unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedKey {
    pub key_id: String,
    pub principal_id: String,
    pub tenant_id: Option<String>,
    pub permission: Permission,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiCredential {
    pub key_id: String,
    pub secret_hash: String,
    pub principal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    pub permission: Permission,
    pub created_at: chrono::DateTime<chrono::Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default = "default_true")]
    pub active: bool,
}

/// Runtime credential registry. The file-backed [`ApiConfig`] remains the
/// bootstrap source; this registry permits revocation and rotation without a
/// process restart.
pub struct ApiCredentialStore {
    config: RwLock<ApiConfig>,
    persist_path: Option<PathBuf>,
}

impl ApiCredentialStore {
    pub fn new(config: &ApiConfig) -> Arc<Self> {
        Self::new_with_persist_path(config, None)
    }

    pub fn new_with_persist_path(config: &ApiConfig, persist_path: Option<PathBuf>) -> Arc<Self> {
        Arc::new(Self {
            config: RwLock::new(config.clone()),
            persist_path,
        })
    }

    pub async fn authenticate_key(&self, key: &str) -> Option<AuthenticatedKey> {
        self.config.read().await.authenticate_key(key)
    }

    /// Whether the credential `key_id` can still authenticate: it exists, is
    /// active and has not expired. Used to refuse one-use stream tickets that
    /// were issued before their credential was revoked or expired.
    pub async fn is_key_usable(&self, key_id: &str) -> bool {
        let config = self.config.read().await;
        let now = chrono::Utc::now();
        config
            .api_keys
            .keys()
            .any(|secret| self::key_id(secret) == key_id)
            || config.credentials.iter().any(|credential| {
                credential.key_id == key_id
                    && credential.active
                    && credential
                        .expires_at
                        .is_none_or(|expires_at| expires_at > now)
            })
    }

    pub async fn list(&self) -> Vec<ApiCredential> {
        self.config.read().await.credentials.clone()
    }

    pub async fn insert(&self, credential: ApiCredential) -> Result<()> {
        let mut config = self.config.write().await;
        if config
            .credentials
            .iter()
            .any(|item| item.key_id == credential.key_id)
        {
            return Err(TlsError::ConfigError {
                message: format!("duplicate credential key_id: {}", credential.key_id),
            });
        }
        config.credentials.push(credential);
        if let Err(error) = config.validate() {
            config.credentials.pop();
            return Err(error);
        }
        if let Err(error) = persist_runtime_config(&config, self.persist_path.as_deref()) {
            config.credentials.pop();
            return Err(error);
        }
        Ok(())
    }

    pub async fn rotate(
        &self,
        key_id: &str,
        secret: &str,
        expires_at: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<ApiCredential> {
        let mut config = self.config.write().await;
        let index = config
            .credentials
            .iter_mut()
            .position(|item| item.key_id == key_id)
            .ok_or_else(|| TlsError::InvalidInput {
                message: format!("unknown credential key_id: {key_id}"),
            })?;
        // Revocation is permanent (RFC 7009 §2.2: a revoked token stays
        // invalid), so rotation must not hand a revoked identity a new secret.
        if !config.credentials[index].active {
            return Err(TlsError::ConfigError {
                message: format!("cannot rotate revoked credential key_id: {key_id}"),
            });
        }
        let previous = config.credentials[index].clone();
        let credential = &mut config.credentials[index];
        credential.secret_hash = hash_secret(secret);
        credential.created_at = chrono::Utc::now();
        credential.expires_at = expires_at;
        credential.active = true;
        if credential
            .expires_at
            .is_some_and(|expires_at| expires_at <= credential.created_at)
        {
            config.credentials[index] = previous;
            return Err(TlsError::InvalidInput {
                message: "expires_at must be after the rotation time".to_string(),
            });
        }
        let rotated = credential.clone();
        if let Err(error) = persist_runtime_config(&config, self.persist_path.as_deref()) {
            config.credentials[index] = previous;
            return Err(error);
        }
        Ok(rotated)
    }

    pub async fn revoke(&self, key_id: &str) -> Result<ApiCredential> {
        let mut config = self.config.write().await;
        // An expired administrator cannot sign in, so it does not keep the
        // API manageable: only count administrators that still authenticate.
        let now = chrono::Utc::now();
        let usable_admin = |item: &ApiCredential| {
            item.active
                && item.permission == Permission::Admin
                && item.expires_at.is_none_or(|expires_at| expires_at > now)
        };
        let usable_admins = config
            .credentials
            .iter()
            .filter(|item| usable_admin(item))
            .count();
        let index = config
            .credentials
            .iter_mut()
            .position(|item| item.key_id == key_id)
            .ok_or_else(|| TlsError::InvalidInput {
                message: format!("unknown credential key_id: {key_id}"),
            })?;
        let previous = config.credentials[index].clone();
        let credential = &mut config.credentials[index];
        if usable_admin(credential) && usable_admins <= 1 {
            return Err(TlsError::ConfigError {
                message: "cannot revoke the last active administrator credential".to_string(),
            });
        }
        credential.active = false;
        let revoked = credential.clone();
        if let Err(error) = persist_runtime_config(&config, self.persist_path.as_deref()) {
            config.credentials[index] = previous;
            return Err(error);
        }
        Ok(revoked)
    }
}

fn persist_runtime_config(config: &ApiConfig, path: Option<&Path>) -> Result<()> {
    let Some(path) = path else {
        return Ok(());
    };
    let serialized = toml::to_string_pretty(config).map_err(|error| TlsError::ConfigError {
        message: format!("failed to serialize runtime API config: {error}"),
    })?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).truncate(true).create(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|source| TlsError::FileSystemError {
            path: path.display().to_string(),
            source,
        })?;
    write_and_sync_runtime_config(&mut file, serialized.as_bytes(), path)
}

fn write_runtime_config(writer: &mut impl Write, contents: &[u8], path: &Path) -> Result<()> {
    writer
        .write_all(contents)
        .map_err(|source| TlsError::FileSystemError {
            path: path.display().to_string(),
            source,
        })?;
    Ok(())
}

trait RuntimeConfigFile: Write {
    fn sync_all(&self) -> std::io::Result<()>;
}

impl RuntimeConfigFile for std::fs::File {
    fn sync_all(&self) -> std::io::Result<()> {
        std::fs::File::sync_all(self)
    }
}

fn write_and_sync_runtime_config(
    writer: &mut impl RuntimeConfigFile,
    contents: &[u8],
    path: &Path,
) -> Result<()> {
    write_runtime_config(writer, contents, path)?;
    sync_runtime_config(path, writer.sync_all())
}

fn sync_runtime_config(path: &Path, result: std::io::Result<()>) -> Result<()> {
    result.map_err(|source| TlsError::FileSystemError {
        path: path.display().to_string(),
        source,
    })
}

const fn default_true() -> bool {
    true
}

const fn default_job_retention_seconds() -> u64 {
    7 * 24 * 60 * 60
}

/// Kept below Kubernetes' default `terminationGracePeriodSeconds` (30 s) so the
/// jobs released at the end of the grace are requeued before the SIGKILL.
const fn default_shutdown_grace_seconds() -> u64 {
    25
}

/// One hour, the database job lease.
const fn default_max_scan_duration_seconds() -> u64 {
    60 * 60
}

const fn default_auth_failure_limit() -> u32 {
    10
}

const fn default_auth_failure_window_seconds() -> u64 {
    5 * 60
}

/// Longest accepted failed-authentication window (one day).
const MAX_AUTH_FAILURE_WINDOW_SECONDS: u64 = 24 * 60 * 60;

impl ApiCredential {
    pub fn from_secret(
        key_id: String,
        secret: &str,
        principal_id: String,
        tenant_id: Option<String>,
        permission: Permission,
    ) -> Self {
        Self {
            key_id,
            secret_hash: hash_secret(secret),
            principal_id,
            tenant_id,
            permission,
            created_at: chrono::Utc::now(),
            expires_at: None,
            active: true,
        }
    }
}

impl Default for ApiConfig {
    fn default() -> Self {
        let mut config = Self::without_credentials();

        // SECURITY: Generate random API key instead of hardcoded default (CWE-798)
        // This prevents unauthorized access if default config is used in production
        let random_key = generate_secure_api_key();
        config.api_keys.insert(random_key, Permission::User);

        // In production, users should set their own keys via config file.
        let event_name = "api.config.generated_key";
        let message = "Generated a temporary API key; configure persistent keys for production";
        tracing::warn!(event_name, message);
        config
    }
}

impl ApiConfig {
    /// The default settings with no key or credential: the base of
    /// [`Default`] (which adds a temporary key) and of the example config
    /// (which adds the persistent bootstrap credential instead).
    fn without_credentials() -> Self {
        let api_keys = HashMap::new();
        Self {
            // SECURITY: Bind to localhost by default to prevent external access
            // Users must explicitly configure 0.0.0.0 to allow external connections
            host: "127.0.0.1".to_string(),
            port: 8080,
            max_concurrent_scans: 10,
            local_executor: true,
            api_keys,
            credentials: Vec::new(),
            enable_cors: false, // SECURITY: Disable CORS by default
            allowed_origins: Vec::new(),
            rate_limit_per_minute: 100,
            auth_failure_limit: default_auth_failure_limit(),
            auth_failure_window_seconds: default_auth_failure_window_seconds(),
            max_body_size: 1024 * 1024,   // 1MB
            request_timeout_seconds: 300, // 5 minutes
            ws_ping_interval_seconds: 30,
            job_queue_capacity: 1000,
            job_storage_dir: None,
            job_backend: JobBackend::Memory,
            job_retention_seconds: default_job_retention_seconds(),
            shutdown_grace_seconds: default_shutdown_grace_seconds(),
            max_scan_duration_seconds: default_max_scan_duration_seconds(),
            webhook_signing_secret_file: None,
            allow_loopback_webhooks: false,
            tls_cert_file: None,
            tls_key_file: None,
            tls_client_ca_file: None,
            worker_allowed_cidrs: Vec::new(),
            trusted_proxy_cidrs: Vec::new(),
            enable_swagger: false,
            policy_dir: None,
        }
    }
}

/// Generate a cryptographically secure random API key
///
/// SECURITY: Uses system random number generator for unpredictable keys
pub(crate) fn generate_secure_api_key() -> String {
    use rand::RngExt;

    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ\
                             abcdefghijklmnopqrstuvwxyz\
                             0123456789-_";
    const KEY_LENGTH: usize = 32;

    let mut rng = rand::rng();

    let key: String = (0..KEY_LENGTH)
        .map(|_| {
            let idx = rng.random_range(0..CHARSET.len());
            char::from(*CHARSET.get(idx).unwrap_or(&b'A'))
        })
        .collect();

    format!("auto-{}", key)
}

impl ApiConfig {
    /// Load the optional webhook signing secret for standalone workers.
    pub(crate) fn webhook_signing_secret(&self) -> Result<Option<Vec<u8>>> {
        self.webhook_signing_secret_file
            .as_deref()
            .map(crate::api::state::load_webhook_signing_secret)
            .transpose()
    }

    /// Create config from file
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let config = Self::from_file_unvalidated(path)?;
        config.validate()?;
        Ok(config)
    }

    pub(crate) fn from_file_unvalidated(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let size = std::fs::metadata(path)
            .map_err(|e| TlsError::FileSystemError {
                path: path.display().to_string(),
                source: e,
            })?
            .len();
        if size > MAX_API_CONFIG_BYTES {
            return Err(TlsError::InvalidInput {
                message: format!(
                    "API config file too large: {} bytes (max {})",
                    size, MAX_API_CONFIG_BYTES
                ),
            });
        }
        let content = std::fs::read_to_string(path).map_err(|e| TlsError::FileSystemError {
            path: path.display().to_string(),
            source: e,
        })?;
        toml::from_str(&content).map_err(|e| TlsError::ConfigError {
            message: format!("Failed to parse API config {}: {e}", path.display()),
        })
    }

    /// Create example config file
    pub fn create_example(path: impl AsRef<Path>) -> Result<PathBuf> {
        Self::create_example_with_config(path, Self::without_credentials())
    }

    fn create_example_with_config(path: impl AsRef<Path>, config: Self) -> Result<PathBuf> {
        Self::create_example_with_config_and_writer(
            path,
            config,
            |config_file, token_file, config_path, token_path, contents, token| {
                write_example_files(
                    config_file,
                    token_file,
                    config_path,
                    token_path,
                    contents,
                    token,
                )
            },
        )
    }

    fn create_example_with_config_and_writer<F>(
        path: impl AsRef<Path>,
        mut config: Self,
        write_files: F,
    ) -> Result<PathBuf>
    where
        F: FnOnce(std::fs::File, std::fs::File, &Path, &Path, &str, &str) -> Result<()>,
    {
        let path = path.as_ref();
        let token_path = path.with_extension("token");
        let secret = generate_secure_api_key();
        config.api_keys.clear();
        config.credentials = vec![ApiCredential::from_secret(
            "bootstrap-admin".to_string(),
            &secret,
            "bootstrap-admin".to_string(),
            Some("default".to_string()),
            Permission::Admin,
        )];
        let toml = serialize_example_config(&config)?;

        let token_file = open_owner_only_new(&token_path)?;
        let config_file = match open_owner_only_new(path) {
            Ok(file) => file,
            Err(error) => {
                drop(token_file);
                remove_example_file(&token_path, "bootstrap_token");
                return Err(error);
            }
        };

        write_files(config_file, token_file, path, &token_path, &toml, &secret)?;
        // The secret is only in the owner-only token file; the config holds its hash.
        #[rustfmt::skip]
        tracing::info!(event_name = "api.config.bootstrap_credential_created", key_id = "bootstrap-admin", permission = "admin", outcome = "success", "Wrote a persistent bootstrap admin credential to the example config (secret in the token file only)");

        Ok(token_path)
    }

    /// Validate API key and return permission level
    ///
    /// # Security
    /// Uses a two-phase approach to minimize timing side-channel exposure:
    /// 1. Fast length-based pre-filter to avoid processing obviously invalid keys
    /// 2. Constant-time comparison for keys with matching lengths
    ///
    /// All key comparisons take the same amount of time regardless of:
    /// - How many characters match
    /// - The position of the first mismatch
    pub fn validate_key(&self, key: &str) -> Option<Permission> {
        self.authenticate_key(key).map(|key| key.permission)
    }

    pub fn authenticate_key(&self, key: &str) -> Option<AuthenticatedKey> {
        if key.is_empty() {
            return None;
        }

        // Fast pre-filter: collect lengths of all valid keys
        // This is O(n) but doesn't leak timing about specific key content
        let valid_lengths: Vec<usize> = self.api_keys.keys().map(|k| k.len()).collect();

        // Quick reject if key length doesn't match any valid key
        // This is the only length-based optimization that doesn't leak key content
        if self.credentials.is_empty() && !valid_lengths.contains(&key.len()) {
            return None;
        }

        let mut result: Option<Permission> = None;

        for (stored_key, permission) in &self.api_keys {
            let key_bytes = key.as_bytes();
            let stored_bytes = stored_key.as_bytes();

            // Skip keys with different lengths early (but after the length check above)
            if key_bytes.len() != stored_bytes.len() {
                continue;
            }

            // Constant-time comparison for keys of matching length
            let bytes_match: subtle::Choice = key_bytes.ct_eq(stored_bytes);
            let is_match: bool = bytes_match.into();

            if is_match {
                result = Some(*permission);
                // DO NOT break early - continue checking all keys for constant timing
            }
        }

        if let Some(permission) = result {
            let key_id = key_id(key);
            return Some(AuthenticatedKey {
                principal_id: key_id.clone(),
                key_id,
                tenant_id: None,
                permission,
            });
        }

        let presented_hash = hash_secret(key);
        let now = chrono::Utc::now();
        let mut authenticated = None;
        for credential in &self.credentials {
            let hashes_match: bool = presented_hash
                .as_bytes()
                .ct_eq(credential.secret_hash.as_bytes())
                .into();
            let usable = credential.active
                && credential
                    .expires_at
                    .is_none_or(|expires_at| expires_at > now);
            if hashes_match && usable {
                authenticated = Some(AuthenticatedKey {
                    key_id: credential.key_id.clone(),
                    principal_id: credential.principal_id.clone(),
                    tenant_id: credential.tenant_id.clone(),
                    permission: credential.permission,
                });
            }
        }
        authenticated
    }

    /// Add API key
    pub fn add_key(&mut self, key: String, permission: Permission) {
        self.api_keys.insert(key, permission);
    }

    /// Remove API key
    pub fn remove_key(&mut self, key: &str) -> Option<Permission> {
        self.api_keys.remove(key)
    }

    /// `job_retention_seconds` as a duration that the job queues can add to a
    /// completion time and subtract from the current time without leaving
    /// chrono's range (which would panic).
    pub(crate) fn job_retention(&self) -> Result<chrono::Duration> {
        i64::try_from(self.job_retention_seconds)
            .ok()
            .and_then(chrono::Duration::try_seconds)
            .filter(|retention| {
                let now = chrono::Utc::now();
                now.checked_add_signed(*retention).is_some()
                    && now.checked_sub_signed(*retention).is_some()
            })
            .ok_or_else(|| TlsError::ConfigError {
                message: "job_retention_seconds exceeds the supported range".to_string(),
            })
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.port == 0 {
            return Err(TlsError::ConfigError {
                message: "port must be between 1 and 65535".to_string(),
            });
        }
        if self.rate_limit_per_minute == 0 {
            return Err(TlsError::ConfigError {
                message: "rate_limit_per_minute must be greater than 0".to_string(),
            });
        }
        if !(1..=MAX_AUTH_FAILURE_WINDOW_SECONDS).contains(&self.auth_failure_window_seconds) {
            return Err(TlsError::ConfigError {
                message: format!(
                    "auth_failure_window_seconds must be between 1 and {MAX_AUTH_FAILURE_WINDOW_SECONDS}"
                ),
            });
        }
        if self.max_concurrent_scans == 0 {
            return Err(TlsError::ConfigError {
                message: "max_concurrent_scans must be greater than 0".to_string(),
            });
        }
        if self.job_queue_capacity == 0 {
            return Err(TlsError::ConfigError {
                message: "job_queue_capacity must be greater than 0".to_string(),
            });
        }
        if self.job_retention_seconds == 0 {
            return Err(TlsError::ConfigError {
                message: "job_retention_seconds must be greater than 0".to_string(),
            });
        }
        self.job_retention()?;
        if self.max_scan_duration_seconds == 0 {
            return Err(TlsError::ConfigError {
                message: "max_scan_duration_seconds must be greater than 0".to_string(),
            });
        }
        if !self.local_executor && !matches!(self.job_backend, JobBackend::Database) {
            return Err(TlsError::ConfigError {
                message: "local_executor=false requires job_backend=database for external workers"
                    .to_string(),
            });
        }
        if self.request_timeout_seconds == 0 {
            return Err(TlsError::ConfigError {
                message: "request_timeout_seconds must be greater than 0".to_string(),
            });
        }
        if self.max_body_size == 0 {
            return Err(TlsError::ConfigError {
                message: "max_body_size must be greater than 0".to_string(),
            });
        }
        if self.ws_ping_interval_seconds == 0 {
            return Err(TlsError::ConfigError {
                message: "ws_ping_interval_seconds must be greater than 0".to_string(),
            });
        }
        if self.api_keys.is_empty() && self.credentials.is_empty() {
            return Err(TlsError::ConfigError {
                message: "credentials must contain at least one key".to_string(),
            });
        }
        if self.api_keys.keys().any(|key| key.is_empty()) {
            return Err(TlsError::ConfigError {
                message: "api_keys must not contain empty keys".to_string(),
            });
        }
        let mut key_ids = std::collections::HashSet::new();
        for credential in &self.credentials {
            if credential.key_id.trim().is_empty() || credential.principal_id.trim().is_empty() {
                return Err(TlsError::ConfigError {
                    message: "credential key_id and principal_id must not be empty or whitespace"
                        .to_string(),
                });
            }
            // Tenant-less owners are stored with an empty tenant (the job
            // queue's `tenant_id` column), so an empty tenant would share
            // their rows; a credential without a tenant omits the field.
            if credential
                .tenant_id
                .as_deref()
                .is_some_and(|tenant| tenant.trim().is_empty())
            {
                return Err(TlsError::ConfigError {
                    message: format!(
                        "credential {} tenant_id must not be empty or whitespace; omit it for a credential without a tenant",
                        credential.key_id
                    ),
                });
            }
            if !key_ids.insert(&credential.key_id) {
                return Err(TlsError::ConfigError {
                    message: format!("duplicate credential key_id: {}", credential.key_id),
                });
            }
            validate_secret_hash(&credential.secret_hash)?;
            if credential
                .expires_at
                .is_some_and(|expires_at| expires_at <= credential.created_at)
            {
                return Err(TlsError::ConfigError {
                    message: format!(
                        "credential {} expires_at must be after created_at",
                        credential.key_id
                    ),
                });
            }
        }
        if self.enable_cors && self.allowed_origins.is_empty() {
            return Err(TlsError::ConfigError {
                message: "allowed_origins must contain at least one origin when CORS is enabled"
                    .to_string(),
            });
        }
        if self.tls_cert_file.is_some() != self.tls_key_file.is_some() {
            return Err(TlsError::ConfigError {
                message: "tls_cert_file and tls_key_file must be configured together".to_string(),
            });
        }
        if self.tls_client_ca_file.is_some() && self.tls_cert_file.is_none() {
            return Err(TlsError::ConfigError {
                message: "tls_client_ca_file requires native HTTPS certificate and key".to_string(),
            });
        }
        Ok(())
    }
}

fn remove_example_file(path: &Path, file_kind: &'static str) {
    if std::fs::remove_file(path).is_err() {
        let event_name = "api.config.example.cleanup_failed";
        let error_type = "filesystem";
        let error_code = "io";
        let outcome = "file_may_remain";
        let message = "Failed to remove partially created API configuration file";
        tracing::error!(
            event_name, file_kind, error_type, error_code, outcome, message
        );
    }
}

fn write_example_files(
    mut config_file: impl Write,
    mut token_file: impl Write,
    config_path: &Path,
    token_path: &Path,
    config_contents: &str,
    token: &str,
) -> Result<()> {
    let write_result = (|| {
        config_file
            .write_all(config_contents.as_bytes())
            .map_err(|source| TlsError::FileSystemError {
                path: config_path.display().to_string(),
                source,
            })?;
        token_file
            .write_all(token.as_bytes())
            .map_err(|source| TlsError::FileSystemError {
                path: token_path.display().to_string(),
                source,
            })
    })();

    drop(config_file);
    drop(token_file);
    if let Err(error) = write_result {
        remove_example_file(config_path, "api_config");
        remove_example_file(token_path, "bootstrap_token");
        return Err(error);
    }
    Ok(())
}

fn key_id(secret: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, secret.as_bytes());
    format!("key-{}", hex::encode(&digest.as_ref()[..12]))
}

fn hash_secret(secret: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, secret.as_bytes());
    format!("sha256:{}", hex::encode(digest.as_ref()))
}

fn validate_secret_hash(hash: &str) -> Result<()> {
    let Some(encoded) = hash.strip_prefix("sha256:") else {
        return Err(TlsError::ConfigError {
            message: "credential secret_hash must use the sha256:<hex> format".to_string(),
        });
    };
    if encoded.len() != 64 || hex::decode(encoded).is_err() {
        return Err(TlsError::ConfigError {
            message: "credential secret_hash must contain a 32-byte SHA-256 digest".to_string(),
        });
    }
    Ok(())
}

fn open_owner_only_new(path: &Path) -> Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .map_err(|source| TlsError::FileSystemError {
            path: path.display().to_string(),
            source,
        })
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    struct FailingConfigSerialization;

    impl Serialize for FailingConfigSerialization {
        fn serialize<S>(&self, _serializer: S) -> std::result::Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            Err(serde::ser::Error::custom("synthetic serialization failure"))
        }
    }

    struct CapturedOutput(Arc<std::sync::Mutex<Vec<u8>>>);

    struct CapturedWriter(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CapturedWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedOutput {
        type Writer = CapturedWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CapturedWriter(self.0.clone())
        }
    }

    #[test]
    fn failed_example_cleanup_is_logged_without_path_or_file_contents() {
        let directory = tempfile::tempdir().unwrap();
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::ERROR)
            .with_writer(CapturedOutput(output.clone()))
            .finish();

        crate::test_tracing::with_subscriber(subscriber, || {
            remove_example_file(directory.path(), "bootstrap_token");
        });
        CapturedWriter(output.clone())
            .flush()
            .expect("captured writer flush should succeed");

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value =
            serde_json::from_str(output.trim()).expect("cleanup event should be valid JSON");
        assert_eq!(
            event["fields"]["event_name"],
            "api.config.example.cleanup_failed"
        );
        assert_eq!(event["fields"]["file_kind"], "bootstrap_token");
        assert_eq!(event["fields"]["error_type"], "filesystem");
        assert_eq!(event["fields"]["error_code"], "io");
        assert_eq!(event["fields"]["outcome"], "file_may_remain");
        assert!(
            !output.contains(directory.path().to_str().unwrap()),
            "{output}"
        );
    }

    #[test]
    fn sync_runtime_config_preserves_the_path_for_sync_failures() {
        let path = Path::new("api.toml");
        let error = sync_runtime_config(path, Err(std::io::Error::other("sync failed")))
            .expect_err("failed sync should be returned to the caller");

        assert!(matches!(
            error,
            TlsError::FileSystemError { path: ref error_path, .. } if error_path == "api.toml"
        ));
    }

    #[test]
    fn test_default_config_generates_key() {
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::WARN)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let config = crate::test_tracing::with_subscriber(subscriber, ApiConfig::default);
        assert!(!config.api_keys.is_empty());

        let (key, permission) = config.api_keys.iter().next().unwrap();
        assert_eq!(*permission, Permission::User);
        assert_eq!(config.validate_key(key), Some(Permission::User));

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value =
            serde_json::from_str(output.trim()).expect("generated-key event should be JSON");
        assert_eq!(event["fields"]["event_name"], "api.config.generated_key");
        assert_eq!(
            event["fields"]["message"],
            "Generated a temporary API key; configure persistent keys for production"
        );
        assert!(!output.contains(key));
    }

    #[test]
    fn test_add_and_remove_key() {
        let mut config = ApiConfig::default();
        config.add_key("test-key".to_string(), Permission::Admin);

        assert_eq!(config.validate_key("test-key"), Some(Permission::Admin));
        assert_eq!(config.remove_key("test-key"), Some(Permission::Admin));
        assert_eq!(config.validate_key("test-key"), None);
    }

    #[test]
    fn authenticated_key_exposes_stable_id_not_secret() {
        let mut config = ApiConfig::default();
        config.api_keys.clear();
        config.add_key("top-secret".to_string(), Permission::User);

        let authenticated = config
            .authenticate_key("top-secret")
            .expect("key should authenticate");

        assert_eq!(authenticated.permission, Permission::User);
        assert_eq!(authenticated.key_id, authenticated.principal_id);
        assert!(!authenticated.key_id.contains("top-secret"));
        assert_eq!(authenticated.key_id, key_id("top-secret"));
    }

    #[test]
    fn authenticate_key_rejects_a_same_length_nonmatching_key() {
        let mut config = ApiConfig::default();
        config.api_keys.clear();
        config.credentials.clear();
        config.add_key("secret1".to_string(), Permission::User);

        assert!(config.authenticate_key("wrongxx").is_none());
    }

    #[test]
    fn test_cors_requires_explicit_allowed_origin() {
        let config = ApiConfig {
            enable_cors: true,
            ..Default::default()
        };

        let err = config
            .validate()
            .expect_err("CORS without an allowlist must fail");
        assert!(err.to_string().contains("allowed_origins"));
    }

    #[test]
    fn external_workers_require_database_queue() {
        let config = ApiConfig {
            local_executor: false,
            ..Default::default()
        };
        let error = config
            .validate()
            .expect_err("external workers need a shared database queue");
        assert!(error.to_string().contains("job_backend=database"));
    }

    #[test]
    fn validate_rejects_zero_operational_limits_and_missing_credentials() {
        let mut config = ApiConfig::default();
        config.api_keys.clear();
        let missing_credentials = config;
        let mut config = ApiConfig::default();
        config.api_keys.clear();
        config.api_keys.insert(String::new(), Permission::Admin);
        let empty_key = config;

        let cases = [
            (
                ApiConfig {
                    port: 0,
                    ..Default::default()
                },
                "port",
            ),
            (
                ApiConfig {
                    rate_limit_per_minute: 0,
                    ..Default::default()
                },
                "rate_limit_per_minute",
            ),
            (
                ApiConfig {
                    auth_failure_window_seconds: 0,
                    ..Default::default()
                },
                "auth_failure_window_seconds",
            ),
            (
                ApiConfig {
                    auth_failure_window_seconds: MAX_AUTH_FAILURE_WINDOW_SECONDS + 1,
                    ..Default::default()
                },
                "auth_failure_window_seconds",
            ),
            (
                ApiConfig {
                    max_concurrent_scans: 0,
                    ..Default::default()
                },
                "max_concurrent_scans",
            ),
            (
                ApiConfig {
                    job_queue_capacity: 0,
                    ..Default::default()
                },
                "job_queue_capacity",
            ),
            (
                ApiConfig {
                    job_retention_seconds: 0,
                    ..Default::default()
                },
                "job_retention_seconds",
            ),
            (
                ApiConfig {
                    max_scan_duration_seconds: 0,
                    ..Default::default()
                },
                "max_scan_duration_seconds",
            ),
            (
                ApiConfig {
                    request_timeout_seconds: 0,
                    ..Default::default()
                },
                "request_timeout_seconds",
            ),
            (
                ApiConfig {
                    max_body_size: 0,
                    ..Default::default()
                },
                "max_body_size",
            ),
            (
                ApiConfig {
                    ws_ping_interval_seconds: 0,
                    ..Default::default()
                },
                "ws_ping_interval_seconds",
            ),
            (missing_credentials, "credentials"),
            (empty_key, "api_keys"),
        ];

        for (config, expected) in cases {
            let error = config.validate().expect_err("invalid config should fail");
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[test]
    fn validate_rejects_malformed_hashed_credentials() {
        let mut cases = Vec::new();
        let mut config = ApiConfig::default();
        config.credentials.push(ApiCredential::from_secret(
            String::new(),
            "secret",
            "principal".to_string(),
            None,
            Permission::User,
        ));
        cases.push((config, "key_id and principal_id"));

        let mut config = ApiConfig::default();
        config.credentials.push(ApiCredential::from_secret(
            "key-0".to_string(),
            "secret",
            " \t".to_string(),
            None,
            Permission::User,
        ));
        cases.push((config, "key_id and principal_id"));

        for tenant in ["", "  "] {
            let mut config = ApiConfig::default();
            config.credentials.push(ApiCredential::from_secret(
                "key-tenant".to_string(),
                "secret",
                "principal".to_string(),
                Some(tenant.to_string()),
                Permission::User,
            ));
            cases.push((config, "credential key-tenant tenant_id must not be empty"));
        }

        let mut config = ApiConfig::default();
        let credential = ApiCredential::from_secret(
            "duplicate".to_string(),
            "secret",
            "principal".to_string(),
            None,
            Permission::User,
        );
        config.credentials = vec![credential.clone(), credential];
        cases.push((config, "duplicate credential key_id"));

        let mut config = ApiConfig::default();
        let mut credential = ApiCredential::from_secret(
            "key-1".to_string(),
            "secret",
            "principal".to_string(),
            None,
            Permission::User,
        );
        credential.secret_hash = "plaintext-secret".to_string();
        config.credentials.push(credential);
        cases.push((config, "sha256:<hex>"));

        let mut config = ApiConfig::default();
        let mut credential = ApiCredential::from_secret(
            "key-2".to_string(),
            "secret",
            "principal".to_string(),
            None,
            Permission::User,
        );
        credential.secret_hash = format!("sha256:{}", "z".repeat(64));
        config.credentials.push(credential);
        cases.push((config, "32-byte SHA-256 digest"));

        let mut config = ApiConfig::default();
        let mut credential = ApiCredential::from_secret(
            "key-3".to_string(),
            "secret",
            "principal".to_string(),
            None,
            Permission::User,
        );
        credential.expires_at = Some(credential.created_at);
        config.credentials.push(credential);
        cases.push((config, "expires_at must be after created_at"));

        for (config, expected) in cases {
            let error = config
                .validate()
                .expect_err("malformed credential should fail");
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[test]
    fn test_tls_certificate_and_key_paths_must_match() {
        let config = ApiConfig {
            tls_cert_file: Some("server.crt".into()),
            ..Default::default()
        };
        let err = config
            .validate()
            .expect_err("TLS requires both certificate and key");
        assert!(err.to_string().contains("must be configured together"));
    }

    #[test]
    fn test_tls_client_ca_requires_server_tls() {
        let config = ApiConfig {
            tls_client_ca_file: Some("clients-ca.pem".into()),
            ..Default::default()
        };
        let err = config
            .validate()
            .expect_err("mTLS CA cannot be used without server TLS");
        assert!(err.to_string().contains("requires native HTTPS"));
    }

    #[test]
    fn test_validate_key_rejects_empty_key_even_if_configured() {
        let mut config = ApiConfig::default();
        config.add_key(String::new(), Permission::Admin);

        assert_eq!(config.validate_key(""), None);
    }

    #[test]
    fn test_create_example_writes_file() {
        let dir = tempfile::tempdir().expect("tempdir should be created");
        let path = dir.path().join("api.toml");
        let token_path = ApiConfig::create_example(&path).expect("write should succeed");
        let contents = std::fs::read_to_string(&path).expect("read should succeed");
        let token = std::fs::read_to_string(token_path).expect("token should be readable");
        assert!(contents.contains("host"));
        assert!(contents.contains("secret_hash"));
        assert!(!contents.contains(&token));

        let loaded = ApiConfig::from_file(&path).expect("generated config should load");
        let authenticated = loaded
            .authenticate_key(&token)
            .expect("bootstrap token should authenticate");
        assert_eq!(authenticated.key_id, "bootstrap-admin");
        assert_eq!(authenticated.tenant_id.as_deref(), Some("default"));

        // An empty tenant would share the job-queue rows of tenant-less
        // principals, so the file is rejected at load.
        let empty_tenant = contents.replace(r#"tenant_id = "default""#, r#"tenant_id = """#);
        assert_ne!(empty_tenant, contents, "{contents}");
        std::fs::write(&path, empty_tenant).expect("config should be written");
        let error = ApiConfig::from_file(&path).expect_err("empty tenant_id should fail at load");
        assert!(
            error.to_string().contains("tenant_id must not be empty"),
            "{error}"
        );
    }

    #[test]
    fn test_serialize_example_config_reports_serializer_failure() {
        let error = serialize_example_config(&FailingConfigSerialization)
            .expect_err("serialization failure should be returned");

        assert!(matches!(error, TlsError::ConfigError { .. }));
        assert!(error.to_string().contains("Failed to serialize API config"));
    }

    #[cfg(unix)]
    #[test]
    fn create_example_logs_the_persistent_bootstrap_credential_without_its_secret() {
        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api.toml");
        let token_path = crate::test_tracing::with_subscriber(subscriber, || {
            ApiConfig::create_example(&path).expect("write should succeed")
        });
        let secret = std::fs::read_to_string(&token_path).unwrap();
        let secret = secret.trim();
        assert!(!secret.is_empty());

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        // No throwaway temporary key is generated (and warned about).
        assert!(
            events
                .iter()
                .all(|event| event["fields"]["event_name"] != "api.config.generated_key"),
            "{output}"
        );
        let created = events
            .iter()
            .find(|event| {
                event["fields"]["event_name"] == "api.config.bootstrap_credential_created"
            })
            .expect("the bootstrap credential is logged");
        assert_eq!(created["level"], "INFO");
        assert_eq!(created["fields"]["key_id"], "bootstrap-admin");
        assert_eq!(created["fields"]["permission"], "admin");
        // Paths stay out of diagnostics, like the CLI completion event.
        assert!(!output.contains(&dir.path().display().to_string()));
        assert!(!output.contains(secret));
        assert!(!std::fs::read_to_string(&path).unwrap().contains(secret));
    }

    #[test]
    fn test_create_example_reports_config_serialization_failure_before_creating_files() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let directory = tempfile::tempdir().expect("tempdir should be created");
        let config_path = directory.path().join("api.toml");
        let config = ApiConfig {
            job_storage_dir: Some(PathBuf::from(OsString::from_vec(vec![b'j', 0xff]))),
            ..Default::default()
        };

        let error = ApiConfig::create_example_with_config(&config_path, config)
            .expect_err("an unserializable config should fail before file creation");

        assert!(matches!(error, TlsError::ConfigError { .. }));
        assert!(!config_path.exists());
        assert!(!config_path.with_extension("token").exists());
    }

    #[test]
    fn test_create_example_preserves_existing_token_file() {
        let directory = tempfile::tempdir().expect("tempdir should be created");
        let config_path = directory.path().join("api.toml");
        let token_path = config_path.with_extension("token");
        std::fs::write(&token_path, "existing token")
            .expect("existing token fixture should be written");

        ApiConfig::create_example(&config_path)
            .expect_err("an existing bootstrap token must not be overwritten");

        assert!(!config_path.exists());
        assert_eq!(
            std::fs::read_to_string(token_path).unwrap(),
            "existing token"
        );
    }

    #[test]
    fn test_create_example_removes_token_when_config_path_cannot_be_opened() {
        let dir = tempfile::tempdir().expect("tempdir should be created");
        let config_path = dir.path().join("api.toml");
        let token_path = config_path.with_extension("token");
        std::fs::create_dir(&config_path).expect("config path should be occupied by a directory");

        ApiConfig::create_example(&config_path)
            .expect_err("opening a directory as the config file should fail");

        assert!(config_path.is_dir());
        assert!(
            !token_path.exists(),
            "partial bootstrap token must be removed"
        );
    }

    #[test]
    fn test_create_example_write_failures_drop_handles_and_remove_partial_files() {
        use std::io::{self, Write};

        struct FailingWriter(std::fs::File);

        impl Write for FailingWriter {
            fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
                Err(io::Error::other("injected write failure"))
            }

            fn flush(&mut self) -> io::Result<()> {
                self.0.flush()
            }
        }

        for fail_config_write in [true, false] {
            let directory = tempfile::tempdir().expect("tempdir should be created");
            let config_path = directory.path().join("api.toml");
            let token_path = directory.path().join("api.token");
            let config_file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&config_path)
                .expect("config file should be created");
            let token_file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&token_path)
                .expect("token file should be created");
            let config_writer: Box<dyn Write> = if fail_config_write {
                Box::new(FailingWriter(config_file))
            } else {
                Box::new(config_file)
            };
            let token_writer: Box<dyn Write> = if fail_config_write {
                Box::new(token_file)
            } else {
                Box::new(FailingWriter(token_file))
            };

            let error = write_example_files(
                config_writer,
                token_writer,
                &config_path,
                &token_path,
                "config",
                "secret",
            )
            .expect_err("injected write failure should be returned");

            assert!(matches!(error, TlsError::FileSystemError { .. }));
            assert!(!config_path.exists(), "partial config must be removed");
            assert!(!token_path.exists(), "partial token must be removed");
        }
    }

    #[test]
    fn create_example_propagates_write_failures_and_removes_partial_files() {
        use std::io::{self, Write};

        struct FailingWriter(std::fs::File);

        impl Write for FailingWriter {
            fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
                Err(io::Error::other("injected write failure"))
            }

            fn flush(&mut self) -> io::Result<()> {
                self.0.flush()
            }
        }

        let directory = tempfile::tempdir().expect("tempdir should be created");
        let config_path = directory.path().join("api.toml");
        let token_path = config_path.with_extension("token");

        let error = ApiConfig::create_example_with_config_and_writer(
            &config_path,
            ApiConfig::default(),
            |config_file, token_file, config_path, token_path, contents, token| {
                write_example_files(
                    FailingWriter(config_file),
                    token_file,
                    config_path,
                    token_path,
                    contents,
                    token,
                )
            },
        )
        .expect_err("failed example write should be returned to the caller");

        assert!(matches!(error, TlsError::FileSystemError { .. }));
        assert!(!config_path.exists(), "partial config must be removed");
        assert!(!token_path.exists(), "partial token must be removed");
    }

    #[test]
    fn test_create_example_does_not_overwrite_credentials() {
        let dir = tempfile::tempdir().expect("tempdir should be created");
        let path = dir.path().join("api.toml");
        std::fs::write(&path, "existing credentials").expect("fixture should be written");

        ApiConfig::create_example(&path).expect_err("existing credentials must be preserved");
        assert_eq!(
            std::fs::read_to_string(path).expect("fixture should remain readable"),
            "existing credentials"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_create_example_uses_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir should be created");
        let path = dir.path().join("api.toml");
        let token_path = ApiConfig::create_example(&path).expect("write should succeed");

        let mode = std::fs::metadata(path)
            .expect("config metadata should exist")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let token_mode = std::fs::metadata(token_path)
            .expect("token metadata should exist")
            .permissions()
            .mode();
        assert_eq!(token_mode & 0o777, 0o600);
    }

    #[test]
    fn hashed_credentials_enforce_active_state_and_expiry() {
        let mut config = ApiConfig::default();
        config.api_keys.clear();
        let mut credential = ApiCredential::from_secret(
            "key-1".to_string(),
            "secret",
            "principal-1".to_string(),
            Some("tenant-1".to_string()),
            Permission::User,
        );
        config.credentials.push(credential.clone());
        assert!(config.authenticate_key("secret").is_some());

        credential.active = false;
        config.credentials = vec![credential.clone()];
        assert!(config.authenticate_key("secret").is_none());

        credential.active = true;
        credential.expires_at = Some(chrono::Utc::now() - chrono::Duration::seconds(1));
        config.credentials = vec![credential];
        assert!(config.authenticate_key("secret").is_none());
    }

    #[test]
    fn test_from_file_rejects_invalid_config() {
        let dir = tempfile::tempdir().expect("tempdir should be created");
        let path = dir.path().join("api.toml");
        std::fs::write(
            &path,
            r#"
host = "127.0.0.1"
port = 8080
max_concurrent_scans = 0
api_keys = { "test-key" = "User" }
enable_cors = false
rate_limit_per_minute = 100
max_body_size = 1048576
request_timeout_seconds = 300
ws_ping_interval_seconds = 30
job_queue_capacity = 1000
enable_swagger = true
"#,
        )
        .expect("config should be written");

        let err = ApiConfig::from_file(&path).expect_err("invalid config should fail at load");
        assert!(err.to_string().contains("max_concurrent_scans"));
    }

    #[test]
    fn executor_lifecycle_limits_default_and_parse() {
        const BASE: &str = r#"
host = "127.0.0.1"
port = 8080
max_concurrent_scans = 1
enable_cors = false
rate_limit_per_minute = 100
max_body_size = 1048576
request_timeout_seconds = 300
ws_ping_interval_seconds = 30
job_queue_capacity = 1000
enable_swagger = false
"#;
        let defaults: ApiConfig = toml::from_str(BASE).expect("config should parse");
        assert_eq!(defaults.shutdown_grace_seconds, 25);
        assert_eq!(defaults.max_scan_duration_seconds, 3600);
        assert_eq!(defaults.auth_failure_limit, 10);
        assert_eq!(defaults.auth_failure_window_seconds, 300);

        let configured: ApiConfig = toml::from_str(&format!(
            "shutdown_grace_seconds = 0\nmax_scan_duration_seconds = 600\n{BASE}"
        ))
        .expect("config should parse");
        assert_eq!(configured.shutdown_grace_seconds, 0);
        assert_eq!(configured.max_scan_duration_seconds, 600);
    }

    #[test]
    fn config_file_rejects_legacy_plaintext_api_keys() {
        let dir = tempfile::tempdir().expect("tempdir should be created");
        let path = dir.path().join("api.toml");
        let mut config = ApiConfig::default();
        config.api_keys.clear();
        let mut serialized = toml::to_string_pretty(&config).expect("config should serialize");
        serialized.push_str("\napi_keys = { plaintext = \"Admin\" }\n");
        std::fs::write(&path, serialized).expect("fixture should be written");

        let error = ApiConfig::from_file(&path)
            .expect_err("plaintext file credentials must not be accepted");

        assert!(error.to_string().contains("credentials"));
    }

    #[test]
    fn test_from_file_rejects_oversized_config_before_read() {
        let dir = tempfile::tempdir().expect("tempdir should be created");
        let path = dir.path().join("api.toml");
        let file = std::fs::File::create(&path).expect("config should be created");
        file.set_len(MAX_API_CONFIG_BYTES + 1)
            .expect("config should be resized");

        let err = ApiConfig::from_file(&path).expect_err("oversized config should fail");
        assert!(err.to_string().contains("API config file too large"));
    }

    #[test]
    fn test_from_file_rejects_invalid_utf8_and_malformed_toml() {
        let dir = tempfile::tempdir().expect("tempdir should be created");
        let invalid_utf8_path = dir.path().join("invalid-utf8.toml");
        std::fs::write(&invalid_utf8_path, [0xff]).expect("fixture should be written");
        assert!(ApiConfig::from_file(&invalid_utf8_path).is_err());

        let malformed_path = dir.path().join("malformed.toml");
        std::fs::write(&malformed_path, "port = [").expect("fixture should be written");
        let error = ApiConfig::from_file(&malformed_path)
            .expect_err("malformed TOML should fail during parsing");
        assert!(error.to_string().contains("Failed to parse API config"));
    }

    #[test]
    fn from_file_rejects_misspelled_keys_naming_file_and_key() {
        let dir = tempfile::tempdir().expect("tempdir should be created");
        let path = dir.path().join("api.toml");
        let token_path = ApiConfig::create_example(&path).expect("example should be written");
        let example = std::fs::read_to_string(&path).expect("example should be readable");
        ApiConfig::from_file(&path).expect("the example config must load unchanged");
        std::fs::remove_file(&token_path).expect("token should be removable");

        // A typo of worker_allowed_cidrs used to leave the SSRF scope empty.
        let typo = example.replace(
            "worker_allowed_cidrs = []",
            "worker_allowed_cidr = [\"10.0.0.0/8\"]",
        );
        assert_ne!(typo, example);
        std::fs::write(&path, typo).expect("fixture should be written");
        let message = ApiConfig::from_file(&path)
            .expect_err("an unknown key must be rejected")
            .to_string();
        assert!(message.contains("worker_allowed_cidr"), "{message}");
        assert!(message.contains(&path.display().to_string()), "{message}");

        let credential_typo = example.replace("active = true", "actve = false");
        std::fs::write(&path, credential_typo).expect("fixture should be written");
        let message = ApiConfig::from_file(&path)
            .expect_err("an unknown credential key must be rejected")
            .to_string();
        assert!(message.contains("actve"), "{message}");
    }

    #[test]
    fn webhook_signing_secret_loads_only_when_configured() {
        let mut config = ApiConfig::default();
        assert_eq!(config.webhook_signing_secret().unwrap(), None);

        let dir = tempfile::tempdir().expect("tempdir should be created");
        let path = dir.path().join("webhook.secret");
        std::fs::write(&path, [vec![b's'; 32], vec![b'\n']].concat())
            .expect("secret fixture should be written");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("secret permissions should be restricted");
        }
        config.webhook_signing_secret_file = Some(path);

        assert_eq!(
            config.webhook_signing_secret().unwrap(),
            Some(vec![b's'; 32])
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_from_file_does_not_pre_reject_non_utf8_path() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let dir = tempfile::tempdir().expect("tempdir should be created");
        let path = dir.path().join(OsString::from_vec(vec![
            b'a', b'p', b'i', 0xff, b'.', b't', b'o', b'm', b'l',
        ]));

        let err = ApiConfig::from_file(&path)
            .map(|_| ())
            .expect_err("missing non-UTF-8 path should produce a filesystem error");

        assert!(!err.to_string().contains("Invalid config file path"));
    }

    #[tokio::test]
    async fn runtime_store_rotates_and_revokes_without_restart() {
        let config = ApiConfig::default();
        let store = ApiCredentialStore::new(&config);
        let credential = ApiCredential::from_secret(
            "runtime-key".to_string(),
            "old-secret",
            "runtime-principal".to_string(),
            Some("tenant".to_string()),
            Permission::User,
        );
        store
            .insert(credential)
            .await
            .expect("insert should succeed");
        assert!(store.authenticate_key("old-secret").await.is_some());

        store
            .rotate("runtime-key", "new-secret", None)
            .await
            .expect("rotate should succeed");
        assert!(store.authenticate_key("old-secret").await.is_none());
        assert!(store.authenticate_key("new-secret").await.is_some());

        store
            .revoke("runtime-key")
            .await
            .expect("revoke should succeed");
        assert!(store.authenticate_key("new-secret").await.is_none());
    }

    #[tokio::test]
    async fn runtime_store_rejects_rotation_and_revocation_for_unknown_keys() {
        let store = ApiCredentialStore::new(&ApiConfig::default());
        let initial_credentials: Vec<_> = store
            .list()
            .await
            .into_iter()
            .map(|credential| (credential.key_id, credential.secret_hash, credential.active))
            .collect();

        let rotate_error = store
            .rotate("missing-key", "replacement-secret", None)
            .await
            .expect_err("unknown credentials must not be rotated");
        assert!(
            rotate_error
                .to_string()
                .contains("unknown credential key_id")
        );

        let revoke_error = store
            .revoke("missing-key")
            .await
            .expect_err("unknown credentials must not be revoked");
        assert!(
            revoke_error
                .to_string()
                .contains("unknown credential key_id")
        );
        let credentials_after_errors: Vec<_> = store
            .list()
            .await
            .into_iter()
            .map(|credential| (credential.key_id, credential.secret_hash, credential.active))
            .collect();
        assert_eq!(credentials_after_errors, initial_credentials);
    }

    #[tokio::test]
    async fn runtime_store_rolls_back_rejected_and_unpersisted_credential_changes() {
        let dir = tempfile::tempdir().expect("tempdir should be created");
        let missing_path = dir.path().join("missing").join("api.toml");
        let mut config = ApiConfig::default();
        config.credentials.push(ApiCredential::from_secret(
            "runtime-key".to_string(),
            "old-secret",
            "runtime-principal".to_string(),
            Some("tenant".to_string()),
            Permission::User,
        ));
        let store = ApiCredentialStore::new_with_persist_path(&config, Some(missing_path));

        assert_eq!(store.list().await.len(), 1);
        assert!(
            store
                .insert(ApiCredential::from_secret(
                    "runtime-key".to_string(),
                    "duplicate-secret",
                    "another-principal".to_string(),
                    None,
                    Permission::User,
                ))
                .await
                .is_err()
        );
        assert!(
            store
                .insert(ApiCredential::from_secret(
                    "invalid-key".to_string(),
                    "invalid-secret",
                    String::new(),
                    None,
                    Permission::User,
                ))
                .await
                .is_err()
        );
        assert!(store.rotate("missing-key", "secret", None).await.is_err());
        assert!(store.revoke("missing-key").await.is_err());

        let expired_at = chrono::Utc::now() - chrono::Duration::seconds(1);
        assert!(
            store
                .rotate("runtime-key", "expired-secret", Some(expired_at))
                .await
                .is_err()
        );
        assert!(store.authenticate_key("old-secret").await.is_some());

        assert!(
            store
                .rotate("runtime-key", "unpersisted-secret", None)
                .await
                .is_err()
        );
        assert!(store.authenticate_key("old-secret").await.is_some());
        assert!(store.authenticate_key("unpersisted-secret").await.is_none());
        assert!(store.revoke("runtime-key").await.is_err());
        assert!(store.authenticate_key("old-secret").await.is_some());

        assert!(
            store
                .insert(ApiCredential::from_secret(
                    "new-key".to_string(),
                    "new-secret",
                    "new-principal".to_string(),
                    None,
                    Permission::User,
                ))
                .await
                .is_err()
        );
        assert_eq!(store.list().await.len(), 1);

        let mut admin_config = ApiConfig::default();
        admin_config.credentials.push(ApiCredential::from_secret(
            "only-admin".to_string(),
            "admin-secret",
            "admin".to_string(),
            None,
            Permission::Admin,
        ));
        let admin_store = ApiCredentialStore::new(&admin_config);
        assert!(admin_store.revoke("only-admin").await.is_err());
        assert!(admin_store.authenticate_key("admin-secret").await.is_some());
    }

    #[tokio::test]
    async fn runtime_store_reports_which_keys_can_still_authenticate() {
        let mut config = ApiConfig::default();
        config.api_keys.clear();
        config.add_key("legacy-secret".to_string(), Permission::User);
        config.credentials.push(ApiCredential::from_secret(
            "live".to_string(),
            "live-secret",
            "alice".to_string(),
            None,
            Permission::User,
        ));
        let mut expired = ApiCredential::from_secret(
            "expired".to_string(),
            "expired-secret",
            "bob".to_string(),
            None,
            Permission::User,
        );
        expired.expires_at = Some(chrono::Utc::now() - chrono::Duration::hours(1));
        config.credentials.push(expired);
        let store = ApiCredentialStore::new(&config);

        assert!(store.is_key_usable(&key_id("legacy-secret")).await);
        assert!(store.is_key_usable("live").await);
        assert!(!store.is_key_usable("expired").await);
        assert!(!store.is_key_usable("missing").await);
        store.revoke("live").await.expect("user key can be revoked");
        assert!(!store.is_key_usable("live").await);
    }

    #[tokio::test]
    async fn runtime_store_keeps_the_last_unexpired_administrator() {
        let mut config = ApiConfig::default();
        config.credentials.push(ApiCredential::from_secret(
            "live-admin".to_string(),
            "live-admin-secret",
            "admin".to_string(),
            None,
            Permission::Admin,
        ));
        let mut expired = ApiCredential::from_secret(
            "expired-admin".to_string(),
            "expired-admin-secret",
            "old-admin".to_string(),
            None,
            Permission::Admin,
        );
        expired.expires_at = Some(chrono::Utc::now() - chrono::Duration::hours(1));
        config.credentials.push(expired);
        let store = ApiCredentialStore::new(&config);

        // The expired administrator cannot authenticate, so revoking the
        // live one would lock every administrator out.
        let error = store
            .revoke("live-admin")
            .await
            .expect_err("the last usable administrator must stay active");
        assert!(matches!(error, TlsError::ConfigError { .. }));
        assert!(store.authenticate_key("live-admin-secret").await.is_some());

        // Revoking the expired administrator itself remains possible.
        let revoked = store
            .revoke("expired-admin")
            .await
            .expect("an expired administrator can be revoked");
        assert!(!revoked.active);
    }

    #[tokio::test]
    async fn runtime_store_persists_rotation_and_revocation() {
        let dir = tempfile::tempdir().expect("tempdir should be created");
        let path = dir.path().join("api.toml");
        ApiConfig::create_example(&path).expect("example config should be created");
        let config = ApiConfig::from_file(&path).expect("config should load");
        let store = ApiCredentialStore::new_with_persist_path(&config, Some(path.clone()));
        store
            .insert(ApiCredential::from_secret(
                "runtime-key".to_string(),
                "old-secret",
                "runtime-principal".to_string(),
                Some("tenant".to_string()),
                Permission::User,
            ))
            .await
            .expect("insert should persist");
        store
            .rotate("runtime-key", "new-secret", None)
            .await
            .expect("rotate should persist");

        let reloaded = ApiConfig::from_file(&path).expect("persisted config should reload");
        assert_eq!(reloaded.validate_key("new-secret"), Some(Permission::User));
        assert_eq!(reloaded.validate_key("old-secret"), None);

        store
            .revoke("runtime-key")
            .await
            .expect("revoke should persist");
        let reloaded = ApiConfig::from_file(&path).expect("revoked config should reload");
        assert_eq!(reloaded.validate_key("new-secret"), None);
    }

    #[cfg(unix)]
    #[test]
    fn runtime_config_persistence_rejects_non_utf8_paths_before_writing() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let directory = tempfile::tempdir().expect("tempdir should be created");
        let config_path = directory.path().join("api.toml");
        let config = ApiConfig {
            job_storage_dir: Some(PathBuf::from(OsString::from_vec(vec![b'j', 0xff]))),
            ..Default::default()
        };

        let error = persist_runtime_config(&config, Some(&config_path))
            .expect_err("non-UTF-8 paths must fail configuration serialization");

        assert!(matches!(error, TlsError::ConfigError { .. }));
        assert!(
            !config_path.exists(),
            "serialization fails before opening the file"
        );
    }

    #[test]
    fn file_backed_writers_report_failures_from_read_only_handles() {
        // Read-only `File` handles make writes fail portably, exercising the
        // shipped `File` instantiations rather than test-only writer types.
        let directory = tempfile::tempdir().expect("tempdir should be created");
        let runtime_path = directory.path().join("runtime.toml");
        std::fs::write(&runtime_path, "").expect("runtime fixture should be written");
        let mut read_only =
            std::fs::File::open(&runtime_path).expect("runtime fixture should open");
        let error = write_and_sync_runtime_config(&mut read_only, b"config", &runtime_path)
            .expect_err("writing through a read-only handle fails");
        assert!(matches!(error, TlsError::FileSystemError { .. }));

        let config_path = directory.path().join("api.toml");
        let token_path = directory.path().join("api.token");
        std::fs::write(&config_path, "").expect("config fixture should be written");
        std::fs::write(&token_path, "").expect("token fixture should be written");
        let error = write_example_files(
            std::fs::File::open(&config_path).expect("config fixture should open"),
            std::fs::File::open(&token_path).expect("token fixture should open"),
            &config_path,
            &token_path,
            "config",
            "secret",
        )
        .expect_err("read-only example handles fail");
        assert!(matches!(error, TlsError::FileSystemError { .. }));
        assert!(!config_path.exists(), "partial config must be removed");
        assert!(!token_path.exists(), "partial token must be removed");
    }

    #[test]
    fn runtime_config_persistence_reports_write_failures() {
        struct FailedWriter;

        impl Write for FailedWriter {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("write failed"))
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl RuntimeConfigFile for FailedWriter {
            fn sync_all(&self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let error =
            write_and_sync_runtime_config(&mut FailedWriter, b"config", Path::new("runtime.toml"))
                .expect_err("failed writes should be reported");

        assert!(matches!(error, TlsError::FileSystemError { .. }));
        assert!(error.to_string().contains("runtime.toml"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn runtime_config_persistence_reports_device_write_and_sync_failures() {
        let config = ApiConfig::default();

        for path in [Path::new("/dev/full"), Path::new("/dev/null")] {
            let error = persist_runtime_config(&config, Some(path))
                .expect_err("device write or sync failure should be reported");
            assert!(matches!(error, TlsError::FileSystemError { .. }));
            assert!(error.to_string().contains(&path.display().to_string()));
        }
    }
}
