// Database Configuration
// Handles PostgreSQL and SQLite database configuration

use crate::utils::network::canonical_target;
use crate::utils::path_ext::PathExt;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const MAX_DATABASE_CONFIG_BYTES: u64 = 1024 * 1024;

/// Database type
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DatabaseType {
    Postgres,
    Sqlite,
}

/// Database configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseConfig {
    #[serde(rename = "type")]
    pub db_type: DatabaseType,

    // PostgreSQL settings
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<u32>,

    // SQLite settings
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
}

/// Retention policy configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionConfig {
    /// Delete scans older than this many days; 0 keeps scans forever.
    pub max_age_days: i64,
}

/// Full configuration structure. Unknown keys and sections are rejected: a
/// misspelled `[retention]` or `max_connections` would otherwise leave the
/// setting at its default without a word.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub database: DatabaseConfig,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub retention: Option<RetentionConfig>,
}

impl DatabaseConfig {
    /// Create PostgreSQL configuration
    pub fn postgres(
        host: String,
        port: u16,
        database: String,
        username: String,
        password: String,
    ) -> Self {
        Self {
            db_type: DatabaseType::Postgres,
            host: Some(host),
            port: Some(port),
            database: Some(database),
            username: Some(username),
            password: Some(password),
            max_connections: Some(10),
            path: None,
        }
    }

    /// Create SQLite configuration
    pub fn sqlite(path: PathBuf) -> Self {
        Self {
            db_type: DatabaseType::Sqlite,
            host: None,
            port: None,
            database: None,
            username: None,
            password: None,
            max_connections: None,
            path: Some(path),
        }
    }

    /// Generate database URL for sqlx
    pub fn connection_string(&self) -> crate::Result<String> {
        match self.db_type {
            DatabaseType::Postgres => {
                let host = self.host.as_ref().ok_or_else(|| {
                    crate::TlsError::DatabaseError("Missing PostgreSQL host".to_string())
                })?;
                let host_for_validation = host
                    .strip_prefix('[')
                    .and_then(|value| value.strip_suffix(']'))
                    .unwrap_or(host);
                crate::security::validate_hostname(host_for_validation).map_err(|error| {
                    crate::TlsError::DatabaseError(format!("Invalid PostgreSQL host: {error}"))
                })?;
                let port = self.port.ok_or_else(|| {
                    crate::TlsError::DatabaseError("Missing PostgreSQL port".to_string())
                })?;
                if port == 0 {
                    return Err(crate::TlsError::DatabaseError(
                        "PostgreSQL port must be greater than 0".to_string(),
                    ));
                }
                let database = self.database.as_ref().ok_or_else(|| {
                    crate::TlsError::DatabaseError("Missing database name".to_string())
                })?;
                let username = self.username.as_ref().ok_or_else(|| {
                    crate::TlsError::DatabaseError("Missing username".to_string())
                })?;
                // SECURITY: URL-encode userinfo/path fields so reserved
                // characters cannot break the PostgreSQL URL structure.
                let encoded_username = urlencoding::encode(username);
                let encoded_database = urlencoding::encode(database);
                let authority = canonical_target(host, port);

                // Without `password` the URL carries no password and sqlx
                // follows libpq: PGPASSWORD, then the password file
                // (PGPASSFILE, else ~/.pgpass).
                let Some(password) = self.password.as_deref() else {
                    return Ok(format!(
                        "postgres://{encoded_username}@{authority}/{encoded_database}"
                    ));
                };
                if !password.is_empty() {
                    #[rustfmt::skip]
                    tracing::warn!(event_name = "database.config.password_in_connection_string", database_backend = "postgres", "Database password is stored in the database config file; remove `password` and set PGPASSWORD or a password file (PGPASSFILE, default ~/.pgpass) instead");
                }

                Ok(format!(
                    "postgres://{}:{}@{}/{}",
                    encoded_username,
                    urlencoding::encode(password),
                    authority,
                    encoded_database
                ))
            }
            DatabaseType::Sqlite => {
                let path = self.path.as_ref().ok_or_else(|| {
                    crate::TlsError::DatabaseError("Missing SQLite path".to_string())
                })?;
                if path.as_os_str().is_empty() {
                    return Err(crate::TlsError::DatabaseError(
                        "SQLite path must not be empty".to_string(),
                    ));
                }

                // SQLx expects a proper SQLite connection string
                let path_str = path.to_str_checked()?;
                Ok(Self::sqlite_connection_string(path_str, cfg!(windows)))
            }
        }
    }

    fn sqlite_connection_string(path: &str, windows: bool) -> String {
        if path == ":memory:" {
            format!("sqlite:{}", path)
        } else if path.starts_with('/') {
            format!("sqlite://{}", path)
        } else if windows && path.as_bytes().get(1).is_some_and(|b| *b == b':') {
            format!("sqlite:///{}", path)
        } else {
            format!("sqlite:{}", path)
        }
    }

    /// Load configuration from TOML file
    pub fn from_file(path: impl AsRef<Path>) -> crate::Result<Config> {
        Self::read_config_file(path.as_ref())
    }

    fn read_config_file(path: &Path) -> crate::Result<Config> {
        let size = std::fs::metadata(path)
            .map_err(|source| crate::TlsError::file(path, source))?
            .len();
        if size > MAX_DATABASE_CONFIG_BYTES {
            return Err(crate::TlsError::InvalidInput {
                message: format!(
                    "Database config file too large: {} bytes (max {})",
                    size, MAX_DATABASE_CONFIG_BYTES
                ),
            });
        }
        let contents =
            std::fs::read_to_string(path).map_err(|source| crate::TlsError::file(path, source))?;

        let config: Config = toml::from_str(&contents).map_err(|e| {
            crate::TlsError::DatabaseError(format!(
                "Failed to parse config {}: {}",
                path.display(),
                e
            ))
        })?;
        config.validate()?;

        Ok(config)
    }

    /// Create example configuration file
    pub fn create_example_config(path: impl AsRef<Path>) -> crate::Result<()> {
        Self::write_example_config(path.as_ref())
    }

    fn write_example_config(path: &Path) -> crate::Result<()> {
        let example = r#"[database]
# Database type: "postgres" or "sqlite"
type = "postgres"

# PostgreSQL configuration
host = "localhost"
port = 5432
database = "cipherrun"
username = "cipherrun_user"
# Leave `password` out to read it the libpq way: PGPASSWORD, else the
# password file named by PGPASSFILE (default ~/.pgpass, mode 0600).
# A password written here works but logs a warning at every connection.
# password = "secure_password"
max_connections = 10

# SQLite configuration (uncomment to use)
# type = "sqlite"
# path = "./cipherrun.db"

[retention]
# Delete scans older than this many days. Applied whenever CipherRun opens
# this database (--store, --history, --cleanup-days, --db-init) and hourly
# while --serve runs. 0 keeps scans forever.
max_age_days = 365
"#;

        // Like --api-config-example, an existing file (a configured
        // database.toml with its password) is never replaced, and the new file
        // is owner-only because it is where the password will be written.
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let write_error = |e: std::io::Error| {
            crate::TlsError::DatabaseError(format!(
                "Failed to write config {}: {}",
                path.display(),
                e
            ))
        };
        let mut file = options.open(path).map_err(write_error)?;
        std::io::Write::write_all(&mut file, example.as_bytes()).map_err(write_error)?;

        Ok(())
    }
}

impl Config {
    fn validate(&self) -> crate::Result<()> {
        if self.database.db_type == DatabaseType::Postgres && matches!(self.database.port, Some(0))
        {
            return Err(crate::TlsError::DatabaseError(
                "PostgreSQL port must be greater than 0".to_string(),
            ));
        }
        if matches!(self.database.max_connections, Some(0)) {
            return Err(crate::TlsError::DatabaseError(
                "max_connections must be greater than 0".to_string(),
            ));
        }
        if let Some(retention) = &self.retention
            && retention.max_age_days < 0
        {
            return Err(crate::TlsError::DatabaseError(
                "retention max_age_days must be non-negative".to_string(),
            ));
        }
        Ok(())
    }
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self::sqlite(PathBuf::from("cipherrun.db"))
    }
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self { max_age_days: 365 }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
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
    #[cfg(unix)]
    use std::ffi::OsString;
    #[cfg(unix)]
    use std::os::unix::ffi::OsStringExt;

    fn write_config(contents: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = dir.path().join("db.toml");
        std::fs::write(&path, contents).expect("test assertion should succeed");
        (dir, path)
    }

    #[test]
    fn test_postgres_connection_string() {
        let config = DatabaseConfig::postgres(
            "localhost".to_string(),
            5432,
            "testdb".to_string(),
            "user".to_string(),
            "pass".to_string(),
        );

        let conn_str = config
            .connection_string()
            .expect("test assertion should succeed");
        assert_eq!(conn_str, "postgres://user:pass@localhost:5432/testdb");
    }

    #[test]
    fn connection_string_warning_does_not_log_password() {
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(output.clone())
            .finish();
        let password = "sensitive-database-password";
        let config = DatabaseConfig::postgres(
            "localhost".to_string(),
            5432,
            "testdb".to_string(),
            "user".to_string(),
            password.to_string(),
        );

        let connection_string = crate::test_tracing::with_subscriber(subscriber, || {
            config
                .connection_string()
                .expect("connection string should build")
        });
        let logs = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();

        assert!(connection_string.contains(password));
        assert!(logs.contains("database.config.password_in_connection_string"));
        assert!(logs.contains("PGPASSWORD"));
        assert!(!logs.contains(password));
    }

    #[test]
    fn postgres_config_without_password_defers_to_pgpassword_and_pgpass() {
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(output.clone())
            .finish();
        let mut config = DatabaseConfig::postgres(
            "localhost".to_string(),
            5432,
            "testdb".to_string(),
            "user".to_string(),
            "unused".to_string(),
        );
        config.password = None;

        let connection_string = crate::test_tracing::with_subscriber(subscriber, || {
            config
                .connection_string()
                .expect("a config without password should build a connection string")
        });
        let logs = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();

        assert_eq!(connection_string, "postgres://user@localhost:5432/testdb");
        assert!(!logs.contains("database.config.password_in_connection_string"));
    }

    #[test]
    fn test_sqlite_connection_string() {
        let config = DatabaseConfig::sqlite(PathBuf::from("/tmp/test.db"));
        let conn_str = config
            .connection_string()
            .expect("test assertion should succeed");
        assert!(conn_str.contains("sqlite:"));
    }

    #[test]
    fn sqlite_connection_string_formats_windows_absolute_paths() {
        assert_eq!(
            DatabaseConfig::sqlite_connection_string(r"C:\cache.db", true),
            "sqlite:///C:\\cache.db"
        );
        assert_eq!(
            DatabaseConfig::sqlite_connection_string(r"C:\cache.db", false),
            r"sqlite:C:\cache.db"
        );
    }

    #[test]
    fn empty_postgres_password_does_not_emit_embedded_password_warning() {
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(output.clone())
            .finish();
        let config = DatabaseConfig::postgres(
            "localhost".to_string(),
            5432,
            "testdb".to_string(),
            "user".to_string(),
            String::new(),
        );

        crate::test_tracing::with_subscriber(subscriber, || {
            config
                .connection_string()
                .expect("empty password should still build a connection string")
        });
        let logs = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert!(!logs.contains("database.config.password_in_connection_string"));
    }

    #[test]
    fn test_sqlite_connection_string_rejects_empty_path() {
        let config = DatabaseConfig::sqlite(PathBuf::new());
        let err = config
            .connection_string()
            .expect_err("empty SQLite path should fail");

        assert!(err.to_string().contains("SQLite path"));
    }

    #[test]
    fn test_sqlite_connection_string_rejects_missing_path() {
        let mut config = DatabaseConfig::sqlite(PathBuf::from("unused.db"));
        config.path = None;
        let err = config
            .connection_string()
            .expect_err("missing SQLite path should fail");

        assert!(err.to_string().contains("Missing SQLite path"));
    }

    #[cfg(unix)]
    #[test]
    fn test_sqlite_connection_string_rejects_non_utf8_path() {
        let invalid = OsString::from_vec(vec![b'd', b'b', 0xff]);
        let config = DatabaseConfig::sqlite(PathBuf::from(invalid));
        let err = config
            .connection_string()
            .expect_err("non-UTF-8 SQLite path should fail");

        assert!(err.to_string().contains("Invalid file path"));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn test_create_example_config_accepts_non_utf8_path() {
        let dir = tempfile::tempdir().expect("test assertion should succeed");
        let filename =
            OsString::from_vec(vec![b'd', b'b', b'-', 0xff, b'.', b't', b'o', b'm', b'l']);
        let path = dir.path().join(filename);

        DatabaseConfig::create_example_config(&path).expect("non-UTF-8 output path should work");

        let contents = std::fs::read_to_string(path).expect("config should be written");
        assert!(contents.contains("[database]"));
    }

    #[test]
    fn test_postgres_connection_string_ipv6_host() {
        let config = DatabaseConfig::postgres(
            "::1".to_string(),
            5432,
            "testdb".to_string(),
            "user".to_string(),
            "pass".to_string(),
        );

        let conn_str = config
            .connection_string()
            .expect("test assertion should succeed");
        assert_eq!(conn_str, "postgres://user:pass@[::1]:5432/testdb");
    }

    #[test]
    fn test_postgres_connection_string_rejects_invalid_values() {
        for (case, host, port, expected) in [
            ("zero port", "localhost", 0, "PostgreSQL port"),
            (
                "invalid host",
                "localhost/path",
                5432,
                "Invalid PostgreSQL host",
            ),
        ] {
            let config = DatabaseConfig::postgres(
                host.to_string(),
                port,
                "testdb".to_string(),
                "user".to_string(),
                "pass".to_string(),
            );

            let err = config.connection_string().expect_err(case);

            assert!(err.to_string().contains(expected), "{case}");
        }
    }

    #[test]
    fn test_postgres_connection_string_rejects_missing_fields() {
        let base = DatabaseConfig::postgres(
            "localhost".to_string(),
            5432,
            "testdb".to_string(),
            "user".to_string(),
            "pass".to_string(),
        );
        let mut missing_host = base.clone();
        missing_host.host = None;
        let mut missing_port = base.clone();
        missing_port.port = None;
        let mut missing_database = base.clone();
        missing_database.database = None;
        let mut missing_username = base;
        missing_username.username = None;

        for (config, expected) in [
            (missing_host, "Missing PostgreSQL host"),
            (missing_port, "Missing PostgreSQL port"),
            (missing_database, "Missing database name"),
            (missing_username, "Missing username"),
        ] {
            let error = config
                .connection_string()
                .expect_err("incomplete PostgreSQL config should fail");
            assert!(error.to_string().contains(expected), "{expected}");
        }
    }

    #[test]
    fn sqlite_connection_strings_cover_memory_and_relative_paths() {
        assert_eq!(
            DatabaseConfig::sqlite(PathBuf::from(":memory:"))
                .connection_string()
                .unwrap(),
            "sqlite::memory:"
        );
        assert_eq!(
            DatabaseConfig::sqlite(PathBuf::from("relative.db"))
                .connection_string()
                .unwrap(),
            "sqlite:relative.db"
        );
    }

    #[test]
    fn database_and_retention_defaults_are_stable() {
        let database = DatabaseConfig::default();
        assert_eq!(database.db_type, DatabaseType::Sqlite);
        assert_eq!(database.path.as_deref(), Some(Path::new("cipherrun.db")));
        assert_eq!(RetentionConfig::default().max_age_days, 365);
    }

    #[test]
    fn test_postgres_connection_string_encodes_reserved_userinfo_and_database() {
        let config = DatabaseConfig::postgres(
            "localhost".to_string(),
            5432,
            "test/db".to_string(),
            "user@tenant".to_string(),
            "p:ss@word".to_string(),
        );

        let conn_str = config
            .connection_string()
            .expect("test assertion should succeed");
        assert_eq!(
            conn_str,
            "postgres://user%40tenant:p%3Ass%40word@localhost:5432/test%2Fdb"
        );
    }

    #[test]
    fn test_postgres_connection_string_strips_existing_brackets() {
        let config = DatabaseConfig::postgres(
            "[::1]".to_string(),
            5432,
            "testdb".to_string(),
            "user".to_string(),
            "pass".to_string(),
        );

        let conn_str = config
            .connection_string()
            .expect("test assertion should succeed");
        assert_eq!(conn_str, "postgres://user:pass@[::1]:5432/testdb");
    }

    #[test]
    fn test_config_from_file_rejects_invalid_values() {
        for (contents, expected) in [
            (
                r#"
[database]
type = "postgres"
host = "localhost"
port = 5432
database = "cipherrun"
username = "user"
password = "pass"
max_connections = 0
"#,
                "max_connections",
            ),
            (
                r#"
[database]
type = "postgres"
host = "localhost"
port = 0
database = "cipherrun"
username = "user"
password = "pass"
"#,
                "PostgreSQL port",
            ),
            (
                r#"
[database]
type = "sqlite"
path = ":memory:"

[retention]
max_age_days = -1
"#,
                "max_age_days",
            ),
        ] {
            let (_dir, path) = write_config(contents);
            let err = DatabaseConfig::from_file(&path).expect_err("invalid config should fail");

            assert!(err.to_string().contains(expected));
        }
    }

    #[test]
    fn test_create_example_config_writes_parseable_defaults() {
        let dir = tempfile::tempdir().expect("test directory should be created");
        let path = dir.path().join("example.toml");

        DatabaseConfig::create_example_config(&path).expect("example config should be written");
        let config = DatabaseConfig::from_file(&path).expect("example config should parse");

        assert_eq!(config.database.db_type, DatabaseType::Postgres);
        assert_eq!(config.database.max_connections, Some(10));
        assert_eq!(
            config
                .retention
                .expect("retention should be present")
                .max_age_days,
            365
        );
    }

    #[test]
    fn test_create_example_config_reports_write_failure() {
        let dir = tempfile::tempdir().expect("test directory should be created");

        let error = DatabaseConfig::create_example_config(dir.path())
            .expect_err("writing a file over a directory should fail");

        assert!(error.to_string().contains("Failed to write config"));
    }

    #[test]
    fn create_example_config_never_replaces_an_existing_file() {
        let dir = tempfile::tempdir().expect("test directory should be created");
        let path = dir.path().join("database.toml");
        std::fs::write(&path, "configured").expect("fixture should be written");

        let message = DatabaseConfig::create_example_config(&path)
            .expect_err("an existing config must be kept")
            .to_string();

        assert!(message.contains("database.toml"), "{message}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "configured");
    }

    #[cfg(unix)]
    #[test]
    fn create_example_config_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("test directory should be created");
        let path = dir.path().join("database.toml");
        DatabaseConfig::create_example_config(&path).expect("example should be written");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn test_config_validation_rejects_zero_max_connections() {
        let (dir, path) = write_config(
            "[database]\ntype = \"sqlite\"\npath = \"db.sqlite\"\nmax_connections = 0\n",
        );
        let error = DatabaseConfig::from_file(path)
            .expect_err("zero maximum connections should fail validation");

        assert!(
            error
                .to_string()
                .contains("max_connections must be greater than 0")
        );
        drop(dir);
    }

    #[test]
    fn test_config_from_file_rejects_oversized_config_before_read() {
        let dir = tempfile::tempdir().expect("test assertion should succeed");
        let path = dir.path().join("db.toml");
        let file = std::fs::File::create(&path).expect("config should be created");
        file.set_len(MAX_DATABASE_CONFIG_BYTES + 1)
            .expect("config should be resized");

        let err = DatabaseConfig::from_file(&path).expect_err("oversized config should fail");
        assert!(err.to_string().contains("Database config file too large"));
    }

    #[test]
    fn test_config_from_file_reports_missing_and_malformed_files() {
        let dir = tempfile::tempdir().expect("test directory should be created");
        let missing = dir.path().join("missing.toml");
        let missing_error =
            DatabaseConfig::from_file(missing).expect_err("missing configuration should fail");
        assert!(matches!(
            missing_error,
            crate::TlsError::FileSystemError { .. }
        ));
        assert!(missing_error.to_string().contains("missing.toml"));

        let directory_error = DatabaseConfig::from_file(dir.path())
            .expect_err("a directory cannot be read as a config file");
        assert!(matches!(
            directory_error,
            crate::TlsError::FileSystemError { .. }
        ));

        let (_dir, malformed) = write_config("[database\ntype = \"sqlite\"\n");
        let parse_error = DatabaseConfig::from_file(malformed)
            .expect_err("malformed TOML configuration should fail");
        assert!(parse_error.to_string().contains("Failed to parse config"));
    }

    #[test]
    fn config_from_file_rejects_unknown_keys_and_sections() {
        // A misspelled section used to leave retention off without a word.
        for (contents, unknown) in [
            (
                "[database]\ntype = \"sqlite\"\npath = \":memory:\"\n\n[retentoin]\nmax_age_days = 1\n",
                "retentoin",
            ),
            (
                "[database]\ntype = \"sqlite\"\npath = \":memory:\"\nmax_conections = 2\n",
                "max_conections",
            ),
            (
                "[database]\ntype = \"sqlite\"\npath = \":memory:\"\n\n[retention]\nmax_age_days = 1\nmax_age_dayz = 2\n",
                "max_age_dayz",
            ),
        ] {
            let (_dir, path) = write_config(contents);
            let message = DatabaseConfig::from_file(&path)
                .expect_err("an unknown key must be rejected")
                .to_string();
            assert!(message.contains(unknown), "{message}");
            assert!(message.contains(&path.display().to_string()), "{message}");
        }
    }

    #[test]
    fn shipped_example_config_loads_unchanged() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("database.toml.example");
        let config = DatabaseConfig::from_file(path).expect("database.toml.example should load");
        assert_eq!(config.retention.expect("retention").max_age_days, 365);
    }
}
