// Database Migrations
// Handles sqlx migrations for both PostgreSQL and SQLite

use crate::db::connection::DatabasePool;
use sqlx::migrate::Migrator;
use std::borrow::Cow;
#[cfg(test)]
use std::fs;
#[cfg(test)]
use std::path::Path;
use std::time::Instant;

/// SQLite migrations compiled into the binary, in application order.
///
/// Migrations are embedded rather than read from a `migrations/` directory
/// relative to the process working directory: an installed binary has no such
/// directory, and an unrelated project's `migrations/` folder in the working
/// directory must never be executed against the CipherRun database.
const SQLITE_MIGRATIONS: &[(&str, &str)] = &[
    (
        "20250109_001_create_scans_table.sql",
        include_str!("../../migrations/20250109_001_create_scans_table.sql"),
    ),
    (
        "20250109_002_create_protocols_table.sql",
        include_str!("../../migrations/20250109_002_create_protocols_table.sql"),
    ),
    (
        "20250109_003_create_cipher_suites_table.sql",
        include_str!("../../migrations/20250109_003_create_cipher_suites_table.sql"),
    ),
    (
        "20250109_004_create_certificates_table.sql",
        include_str!("../../migrations/20250109_004_create_certificates_table.sql"),
    ),
    (
        "20250109_005_create_scan_certificates_table.sql",
        include_str!("../../migrations/20250109_005_create_scan_certificates_table.sql"),
    ),
    (
        "20250109_006_create_vulnerabilities_table.sql",
        include_str!("../../migrations/20250109_006_create_vulnerabilities_table.sql"),
    ),
    (
        "20250109_007_create_ratings_table.sql",
        include_str!("../../migrations/20250109_007_create_ratings_table.sql"),
    ),
    (
        "20250109_008_add_revocation_json_to_scans_table.sql",
        include_str!("../../migrations/20250109_008_add_revocation_json_to_scans_table.sql"),
    ),
    (
        "20260824_001_add_scan_ownership.sql",
        include_str!("../../migrations/20260824_001_add_scan_ownership.sql"),
    ),
    (
        "20261223_001_add_protocol_uncertainty.sql",
        include_str!("../../migrations/20261223_001_add_protocol_uncertainty.sql"),
    ),
    (
        "20261223_002_add_conclusive_vulnerability_checks.sql",
        include_str!("../../migrations/20261223_002_add_conclusive_vulnerability_checks.sql"),
    ),
    (
        "20261224_001_add_scan_certificate_endpoint.sql",
        include_str!("../../migrations/20261224_001_add_scan_certificate_endpoint.sql"),
    ),
    (
        "20261224_002_add_protocol_cipher_rating_endpoint.sql",
        include_str!("../../migrations/20261224_002_add_protocol_cipher_rating_endpoint.sql"),
    ),
    (
        "20261224_003_add_protocol_ciphers_enumerated.sql",
        include_str!("../../migrations/20261224_003_add_protocol_ciphers_enumerated.sql"),
    ),
    (
        "20261224_004_rename_mx_key_type_endpoints.sql",
        include_str!("../../migrations/20261224_004_rename_mx_key_type_endpoints.sql"),
    ),
    (
        "20261226_001_create_scan_unprobed_certificate_chains.sql",
        include_str!("../../migrations/20261226_001_create_scan_unprobed_certificate_chains.sql"),
    ),
];

/// SQLite down migrations compiled into the binary, keyed by file name.
const SQLITE_DOWN_MIGRATIONS: &[(&str, &str)] = &[
    (
        "20250109_008_add_revocation_json_to_scans_table.down.sql",
        include_str!("../../migrations/20250109_008_add_revocation_json_to_scans_table.down.sql"),
    ),
    (
        "20260824_001_add_scan_ownership.down.sql",
        include_str!("../../migrations/20260824_001_add_scan_ownership.down.sql"),
    ),
    (
        "20261223_001_add_protocol_uncertainty.down.sql",
        include_str!("../../migrations/20261223_001_add_protocol_uncertainty.down.sql"),
    ),
    (
        "20261223_002_add_conclusive_vulnerability_checks.down.sql",
        include_str!("../../migrations/20261223_002_add_conclusive_vulnerability_checks.down.sql"),
    ),
    (
        "20261224_001_add_scan_certificate_endpoint.down.sql",
        include_str!("../../migrations/20261224_001_add_scan_certificate_endpoint.down.sql"),
    ),
    (
        "20261224_002_add_protocol_cipher_rating_endpoint.down.sql",
        include_str!("../../migrations/20261224_002_add_protocol_cipher_rating_endpoint.down.sql"),
    ),
    (
        "20261224_003_add_protocol_ciphers_enumerated.down.sql",
        include_str!("../../migrations/20261224_003_add_protocol_ciphers_enumerated.down.sql"),
    ),
    (
        "20261224_004_rename_mx_key_type_endpoints.down.sql",
        include_str!("../../migrations/20261224_004_rename_mx_key_type_endpoints.down.sql"),
    ),
    (
        "20261226_001_create_scan_unprobed_certificate_chains.down.sql",
        include_str!(
            "../../migrations/20261226_001_create_scan_unprobed_certificate_chains.down.sql"
        ),
    ),
];

/// PostgreSQL migrator with the migrations embedded at build time.
fn embedded_postgres_migrator() -> Migrator {
    sqlx::migrate!("./migrations/postgres")
}

/// One SQL migration script and the file name it was recorded under.
struct SqlMigration {
    filename: String,
    sql: Cow<'static, str>,
}

impl SqlMigration {
    fn embedded((filename, sql): &(&'static str, &'static str)) -> Self {
        Self {
            filename: (*filename).to_string(),
            sql: Cow::Borrowed(sql),
        }
    }

    #[cfg(test)]
    fn read(path: &Path, description: &str) -> crate::Result<Self> {
        let filename = migration_filename(path)?.to_string();
        let sql = fs::read_to_string(path).map_err(|e| {
            crate::TlsError::DatabaseError(format!("Failed to read {description} {filename}: {e}"))
        })?;
        Ok(Self {
            filename,
            sql: Cow::Owned(sql),
        })
    }
}

fn embedded_sqlite_migrations() -> Vec<SqlMigration> {
    SQLITE_MIGRATIONS
        .iter()
        .map(SqlMigration::embedded)
        .collect()
}

fn embedded_sqlite_down_migration(filename: &str) -> crate::Result<Option<SqlMigration>> {
    Ok(SQLITE_DOWN_MIGRATIONS
        .iter()
        .find(|(name, _)| *name == filename)
        .map(SqlMigration::embedded))
}

/// Run database migrations
pub async fn run_migrations(pool: &DatabasePool) -> crate::Result<()> {
    let started = Instant::now();
    match pool {
        DatabasePool::Postgres(pg_pool) => {
            run_postgres_migrator(pg_pool, embedded_postgres_migrator()).await?;
        }
        DatabasePool::Sqlite(sqlite_pool) => {
            apply_sqlite_migrations(sqlite_pool, embedded_sqlite_migrations()).await?;
        }
    }
    report_migrations_ready(pool, started);
    Ok(())
}

#[cfg(test)]
async fn run_migrations_from(pool: &DatabasePool, migrations_path: &Path) -> crate::Result<()> {
    let started = Instant::now();

    if !migrations_path.exists() {
        return Err(crate::TlsError::DatabaseError(
            "Migrations directory not found".to_string(),
        ));
    }

    match pool {
        DatabasePool::Postgres(pg_pool) => {
            let migrator = Migrator::new(migrations_path).await.map_err(|e| {
                crate::TlsError::DatabaseError(format!("Failed to create migrator: {}", e))
            })?;
            run_postgres_migrator(pg_pool, migrator).await?;
        }
        DatabasePool::Sqlite(sqlite_pool) => {
            run_sqlite_migrations_manual(sqlite_pool, migrations_path).await?;
        }
    }

    report_migrations_ready(pool, started);
    Ok(())
}

async fn run_postgres_migrator(pg_pool: &sqlx::PgPool, migrator: Migrator) -> crate::Result<()> {
    // The migrator holds a PostgreSQL advisory lock for the whole run, so
    // processes started together (`--serve` and `--worker`) apply each
    // migration once instead of racing on the same CREATE TABLE. The lock is
    // a session lock, which sqlx releases only after a successful run: the
    // connection is closed when dropped, so a failed run cannot leave it held.
    async {
        let mut connection = pg_pool.acquire().await?;
        connection.close_on_drop();
        migrator.run_direct(None, &mut *connection, false).await
    }
    .await
    .map_err(|e| crate::TlsError::DatabaseError(format!("PostgreSQL migration failed: {}", e)))
}

fn report_migrations_ready(pool: &DatabasePool, started: Instant) {
    #[rustfmt::skip]
    tracing::info!(event_name = "database.migrations.completed", operation = "run_migrations", database_backend = match pool.db_type() { crate::db::DatabaseType::Postgres => "postgres", crate::db::DatabaseType::Sqlite => "sqlite" }, duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), outcome = "ready", "Database migrations are ready");
}

/// Manually run SQLite migrations by executing SQL files from a directory
#[cfg(test)]
async fn run_sqlite_migrations_manual(
    pool: &sqlx::SqlitePool,
    migrations_path: &Path,
) -> crate::Result<()> {
    // Find all .sql migration files in migrations directory
    let mut migration_files = Vec::new();
    for entry in fs::read_dir(migrations_path).map_err(|e| {
        crate::TlsError::DatabaseError(format!("Failed to read migrations directory: {}", e))
    })? {
        let path = migration_entry_path(entry)?;
        if path.extension().is_some_and(|ext| ext == "sql")
            && !path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".down.sql"))
        {
            migration_files.push(path);
        }
    }

    // Sort by filename to ensure consistent migration order
    migration_files.sort();

    let migrations = migration_files
        .iter()
        .map(|path| SqlMigration::read(path, "migration file"))
        .collect::<crate::Result<Vec<_>>>()?;
    apply_sqlite_migrations(pool, migrations).await
}

/// Apply SQLite migrations in order, skipping versions already recorded.
async fn apply_sqlite_migrations(
    pool: &sqlx::SqlitePool,
    migrations: Vec<SqlMigration>,
) -> crate::Result<()> {
    // sqlx's SqliteConnectOptions enables `PRAGMA foreign_keys` by default, so the
    // schema's `ON DELETE CASCADE` constraints are enforced on this connection —
    // the partial-scan rollback in `store_scan` (delete_scan) relies on that cascade.

    // One write transaction covers the whole run: BEGIN IMMEDIATE takes the
    // database's write lock up front, so another process migrating the same
    // file waits (busy timeout) and then sees the versions recorded here
    // instead of re-running an ALTER TABLE that already happened.
    let mut transaction = pool
        .begin_with(sqlx::SqlStr::from_static("BEGIN IMMEDIATE"))
        .await
        .map_err(sqlite_migration_transaction_error)?;

    match apply_sqlite_migrations_in(&mut transaction, migrations).await {
        Ok(()) => transaction
            .commit()
            .await
            .map_err(sqlite_migration_transaction_error),
        // Roll back before returning: a dropped sqlx transaction only queues
        // its ROLLBACK on the connection's worker, so the write lock (and, on
        // a shared-cache in-memory database, the schema lock of a table the
        // failed run created) would outlive the error, and the caller's next
        // run on another pooled connection could fail with SQLITE_LOCKED
        // ("database schema is locked") instead of running.
        Err(error) => Err(failed_sqlite_migration_error(
            transaction.rollback().await,
            error,
        )),
    }
}

/// The error of a failed migration run, after its rollback; a failed rollback
/// is logged and the migration error, the cause, is returned.
fn failed_sqlite_migration_error(
    rollback: Result<(), sqlx::Error>,
    error: crate::TlsError,
) -> crate::TlsError {
    if let Err(rollback_error) = rollback {
        #[rustfmt::skip]
        tracing::warn!(event_name = "database.migration.rollback_failed", operation = "migrate", error = %rollback_error, migration_error = %error, "Rolling back the failed SQLite migration transaction failed");
    }
    error
}

/// Run the migrations inside the caller's write transaction.
async fn apply_sqlite_migrations_in(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    migrations: Vec<SqlMigration>,
) -> crate::Result<()> {
    // Create _sqlx_migrations table if it doesn't exist
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS _sqlx_migrations (
            version BIGINT PRIMARY KEY,
            description TEXT NOT NULL,
            installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            success BOOLEAN NOT NULL,
            execution_time BIGINT NOT NULL,
            checksum BLOB NOT NULL
        )
        "#,
    )
    .execute(&mut **transaction)
    .await
    .map_err(|e| {
        crate::TlsError::DatabaseError(format!("Failed to create migrations table: {}", e))
    })?;

    for migration in migrations {
        let filename = migration.filename;

        // Extract version from filename (e.g., "20250109_001_create_scans_table.sql" -> 20250109001)
        let version_str = filename
            .chars()
            .take_while(|c| c.is_numeric() || *c == '_')
            .filter(|c| c.is_numeric())
            .collect::<String>();

        if version_str.is_empty() {
            return Err(crate::TlsError::DatabaseError(format!(
                "Migration filename '{}' does not start with a numeric version",
                filename
            )));
        }

        let version: i64 = version_str.parse().map_err(|_| {
            crate::TlsError::DatabaseError(format!(
                "Failed to parse migration version from {}",
                filename
            ))
        })?;

        // Check if migration has already been run
        let already_run: bool =
            sqlx::query_scalar("SELECT COUNT(*) > 0 FROM _sqlx_migrations WHERE version = ?")
                .bind(version)
                .fetch_one(&mut **transaction)
                .await
                .map_err(|e| {
                    crate::TlsError::DatabaseError(format!(
                        "Failed to check migration status: {}",
                        e
                    ))
                })?;

        if already_run {
            continue; // Migration already applied
        }

        // Read and execute migration SQL
        let sql_content = migration.sql.into_owned();

        // Execute the full SQL content as-is (handles semicolons in strings/comments correctly)
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql_content))
            .execute(&mut **transaction)
            .await
            .map_err(|e| {
                crate::TlsError::DatabaseError(format!(
                    "Failed to execute migration {}: {}",
                    filename, e
                ))
            })?;

        // Record migration as applied
        let checksum_placeholder = vec![0u8; 16]; // Placeholder for checksum
        sqlx::query(
            "INSERT INTO _sqlx_migrations (version, description, success, execution_time, checksum) VALUES (?, ?, ?, ?, ?)"
        )
        .bind(version)
        .bind(&filename)
        .bind(true)
        .bind(0i64) // execution_time placeholder
        .bind(&checksum_placeholder)
        .execute(&mut **transaction)
        .await
        .map_err(|e| crate::TlsError::DatabaseError(format!("Failed to record migration {}: {}", filename, e)))?;
    }

    Ok(())
}

/// A failure to open or commit the transaction that serialises SQLite migrations.
fn sqlite_migration_transaction_error(error: sqlx::Error) -> crate::TlsError {
    crate::TlsError::DatabaseError(format!("SQLite migration transaction failed: {error}"))
}

#[cfg(test)]
fn migration_filename(path: &Path) -> crate::Result<&str> {
    path.file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| crate::TlsError::DatabaseError("Invalid migration filename".to_string()))
}

#[cfg(test)]
fn migration_entry_path(entry: std::io::Result<fs::DirEntry>) -> crate::Result<std::path::PathBuf> {
    entry.map(|entry| entry.path()).map_err(|e| {
        crate::TlsError::DatabaseError(format!("Failed to read migration entry: {}", e))
    })
}

/// Revert last migration
pub async fn revert_migration(pool: &DatabasePool) -> crate::Result<()> {
    match pool {
        DatabasePool::Postgres(pg_pool) => {
            undo_postgres_migration(pg_pool, embedded_postgres_migrator()).await
        }
        DatabasePool::Sqlite(sqlite_pool) => {
            revert_sqlite_migration_with(sqlite_pool, embedded_sqlite_down_migration).await
        }
    }
}

#[cfg(test)]
async fn revert_migration_from(pool: &DatabasePool, migrations_path: &Path) -> crate::Result<()> {
    match pool {
        DatabasePool::Postgres(pg_pool) => {
            let migrator = Migrator::new(migrations_path).await.map_err(|e| {
                crate::TlsError::DatabaseError(format!("Failed to create migrator: {}", e))
            })?;
            undo_postgres_migration(pg_pool, migrator).await
        }
        DatabasePool::Sqlite(sqlite_pool) => {
            revert_sqlite_migration_manual(sqlite_pool, migrations_path).await
        }
    }
}

async fn undo_postgres_migration(pg_pool: &sqlx::PgPool, migrator: Migrator) -> crate::Result<()> {
    migrator.undo(pg_pool, 1).await.map_err(|e| {
        crate::TlsError::DatabaseError(format!("PostgreSQL migration revert failed: {}", e))
    })
}

/// Manually revert the last SQLite migration using down scripts from a directory
#[cfg(test)]
async fn revert_sqlite_migration_manual(
    pool: &sqlx::SqlitePool,
    migrations_path: &Path,
) -> crate::Result<()> {
    revert_sqlite_migration_with(pool, |down_filename| {
        let down_path = migrations_path.join(down_filename);
        down_path
            .exists()
            .then(|| SqlMigration::read(&down_path, "down migration"))
            .transpose()
    })
    .await
}

/// Manually revert the last SQLite migration
///
/// This is needed because forward SQLite migrations use placeholder checksums,
/// which causes sqlx's `Migrator::undo()` to fail with checksum mismatch errors.
///
/// The lookup, the down SQL and the record removal run in one BEGIN IMMEDIATE
/// transaction, as the forward migrations do: another process reverting or
/// migrating the same file waits for the write lock and then sees the state
/// left here, and a failing down script leaves the schema as it was. Foreign
/// keys are off for the revert because SQLite ignores `PRAGMA foreign_keys`
/// inside a transaction, and a table rebuild (the revocation_json revert drops
/// `scans`) would otherwise cascade-delete every child row; a foreign key
/// check before COMMIT then rejects a revert that left dangling references.
async fn revert_sqlite_migration_with(
    pool: &sqlx::SqlitePool,
    find_down_migration: impl Fn(&str) -> crate::Result<Option<SqlMigration>>,
) -> crate::Result<()> {
    let mut connection = pool
        .acquire()
        .await
        .map_err(sqlite_migration_transaction_error)?;
    set_sqlite_foreign_keys(&mut connection, "PRAGMA foreign_keys = OFF").await?;
    let reverted = revert_last_sqlite_migration(&mut connection, find_down_migration).await;
    let restored = set_sqlite_foreign_keys(&mut connection, "PRAGMA foreign_keys = ON").await;
    let version = reverted?;
    restored?;

    #[rustfmt::skip]
    tracing::info!(event_name = "database.migration.reverted", migration_version = version, "Database migration reverted");

    Ok(())
}

/// Switch foreign key enforcement on the revert's connection.
async fn set_sqlite_foreign_keys(
    connection: &mut sqlx::SqliteConnection,
    pragma: &'static str,
) -> crate::Result<()> {
    sqlx::query(pragma)
        .execute(connection)
        .await
        .map(|_| ())
        .map_err(sqlite_migration_transaction_error)
}

/// Revert the last applied SQLite migration in one write transaction and
/// return its version.
async fn revert_last_sqlite_migration(
    connection: &mut sqlx::SqliteConnection,
    find_down_migration: impl Fn(&str) -> crate::Result<Option<SqlMigration>>,
) -> crate::Result<i64> {
    let mut transaction =
        sqlx::Connection::begin_with(connection, sqlx::SqlStr::from_static("BEGIN IMMEDIATE"))
            .await
            .map_err(sqlite_migration_transaction_error)?;

    // Find the last applied migration
    let row: Option<(i64, String)> = sqlx::query_as(
        "SELECT version, description FROM _sqlx_migrations WHERE success = true ORDER BY version DESC LIMIT 1",
    )
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|e| {
        crate::TlsError::DatabaseError(format!("Failed to query migrations table: {}", e))
    })?;

    let (version, description) = match row {
        Some(r) => r,
        None => {
            return Err(crate::TlsError::DatabaseError(
                "No migrations to revert".to_string(),
            ));
        }
    };

    // Look for a .down.sql file matching the migration
    // Try deriving from the description (which stores the original filename)
    let down_filename = description.replace(".sql", ".down.sql");

    if version == 20250109008 {
        revert_scan_revocation_json_sqlite(&mut transaction).await?;
    } else if let Some(down_migration) = find_down_migration(&down_filename)? {
        let sql_content = down_migration.sql.into_owned();

        sqlx::raw_sql(sqlx::AssertSqlSafe(sql_content))
            .execute(&mut *transaction)
            .await
            .map_err(|e| {
                crate::TlsError::DatabaseError(format!(
                    "Failed to execute down migration {}: {}",
                    down_filename, e
                ))
            })?;
    }

    ensure_sqlite_foreign_keys_intact(&mut transaction, version).await?;

    // Remove the migration record
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = ?")
        .bind(version)
        .execute(&mut *transaction)
        .await
        .map_err(|e| {
            crate::TlsError::DatabaseError(format!("Failed to remove migration record: {}", e))
        })?;

    transaction
        .commit()
        .await
        .map_err(sqlite_migration_transaction_error)?;
    Ok(version)
}

/// Step 10 of SQLite's documented ALTER TABLE procedure: with foreign keys
/// off, a down script or a table rebuild can leave child rows that reference
/// missing parents, so `PRAGMA foreign_key_check` runs before COMMIT and any
/// violation fails the revert, whose transaction then rolls back.
async fn ensure_sqlite_foreign_keys_intact(
    connection: &mut sqlx::SqliteConnection,
    version: i64,
) -> crate::Result<()> {
    let violations: Vec<(String, String, String)> =
        sqlx::query_as("SELECT \"table\", COALESCE(CAST(rowid AS TEXT), 'without rowid'), parent FROM pragma_foreign_key_check")
            .fetch_all(connection)
            .await
            .map_err(sqlite_migration_transaction_error)?;
    match violations.first() {
        None => Ok(()),
        Some((table, rowid, parent)) => Err(crate::TlsError::DatabaseError(format!(
            "Reverting migration {version} would leave {} foreign key violation(s) (first: {table} row {rowid} references a missing {parent} row); the revert was rolled back",
            violations.len(),
        ))),
    }
}

/// Rebuild `scans` without `revocation_json`; the caller has foreign keys off.
async fn revert_scan_revocation_json_sqlite(
    connection: &mut sqlx::SqliteConnection,
) -> crate::Result<()> {
    sqlx::raw_sql(
        r#"
        CREATE TABLE scans_revert (
            scan_id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_hostname VARCHAR(255) NOT NULL,
            target_port INTEGER NOT NULL DEFAULT 443,
            scan_timestamp TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            overall_grade VARCHAR(5),
            overall_score INTEGER,
            scan_duration_ms INTEGER,
            scanner_version VARCHAR(50)
        );
        INSERT INTO scans_revert (
            scan_id, target_hostname, target_port, scan_timestamp, overall_grade,
            overall_score, scan_duration_ms, scanner_version
        )
        SELECT
            scan_id, target_hostname, target_port, scan_timestamp, overall_grade,
            overall_score, scan_duration_ms, scanner_version
        FROM scans;
        DROP TABLE scans;
        ALTER TABLE scans_revert RENAME TO scans;
        CREATE INDEX IF NOT EXISTS idx_scans_composite ON scans(target_hostname, target_port, scan_timestamp DESC);
        CREATE INDEX IF NOT EXISTS idx_scans_timestamp ON scans(scan_timestamp DESC);
        "#,
    )
    .execute(connection)
    .await
    .map_err(|e| {
        crate::TlsError::DatabaseError(format!(
            "Failed to revert revocation_json SQLite migration: {}",
            e
        ))
    })?;

    Ok(())
}

#[cfg(test)]
#[path = "migrations_coverage_tests.rs"]
mod coverage_tests;

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::config::DatabaseConfig;
    use sqlx::Row;

    #[test]
    fn embedded_migrations_match_the_migrations_directory() {
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut up = Vec::new();
        let mut down = Vec::new();
        for entry in fs::read_dir(manifest.join("migrations")).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            if name.ends_with(".down.sql") {
                down.push((name, fs::read_to_string(entry.path()).unwrap()));
            } else if name.ends_with(".sql") {
                up.push((name, fs::read_to_string(entry.path()).unwrap()));
            }
        }
        up.sort();
        down.sort();
        let owned = |list: &[(&str, &str)]| {
            list.iter()
                .map(|(name, sql)| (name.to_string(), sql.to_string()))
                .collect::<Vec<_>>()
        };

        assert_eq!(owned(SQLITE_MIGRATIONS), up);
        assert_eq!(owned(SQLITE_DOWN_MIGRATIONS), down);
        assert!(
            embedded_postgres_migrator()
                .iter()
                .any(|migration| migration.version == 20250109001)
        );
    }

    async fn sqlite_pool() -> DatabasePool {
        let config = DatabaseConfig::sqlite(std::path::PathBuf::from(":memory:"));
        DatabasePool::new(&config)
            .await
            .expect("test assertion should succeed")
    }

    #[cfg(feature = "db-postgres")]
    #[tokio::test]
    async fn postgres_migrations_apply_and_report_invalid_sql() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let admin = PgPoolOptions::new()
            .connect(&url)
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!("cipherrun_migrations_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .expect("isolated migration schema should be created");
        let options = PgConnectOptions::from_str(&url)
            .expect("test PostgreSQL URL should be valid")
            .options([("search_path", schema.as_str())]);
        let pool = PgPoolOptions::new()
            .connect_with(options.clone())
            .await
            .expect("isolated schema should accept connections");
        let database = DatabasePool::Postgres(pool.clone());

        let result = async {
            run_migrations(&database).await?;
            revert_migration(&database).await?;

            let invalid = tempfile::tempdir().expect("migration directory should be created");
            fs::write(
                invalid.path().join("20991231_001_invalid.sql"),
                "CREATE TABL;",
            )
            .expect("invalid migration should be written");
            let error = run_migrations_from(&database, invalid.path())
                .await
                .expect_err("invalid PostgreSQL SQL should fail");
            assert!(error.to_string().contains("PostgreSQL migration failed"));
            // The failed run must not keep the migration lock on a pooled
            // connection, or every later migration would wait forever.
            let other = PgPoolOptions::new()
                .connect_with(options.clone())
                .await
                .expect("isolated schema should accept connections");
            let rerun = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                run_migrations(&DatabasePool::Postgres(other.clone())),
            )
            .await;
            other.close().await;
            rerun
                .expect("a failed migration run must release the migration lock")
                .expect("migrations should run after a failed run");

            let invalid_name = tempfile::tempdir().expect("migration directory should be created");
            fs::write(invalid_name.path().join("invalid.sql"), "SELECT 1;")
                .expect("invalid migration name should be written");
            let error = run_migrations_from(&database, invalid_name.path())
                .await
                .expect_err("invalid PostgreSQL migration name should fail");
            assert!(error.to_string().contains("Failed to create migrator"));
            Ok::<(), crate::TlsError>(())
        }
        .await;

        pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await
            .expect("isolated migration schema should be removed");
        admin.close().await;
        result.expect("PostgreSQL migration paths should be exercised");
    }

    /// Processes started together (`--serve` and `--worker` on a fresh database)
    /// each run the migrations; none of them may fail on another's DDL.
    #[cfg(feature = "db-postgres")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn postgres_concurrent_migrations_on_a_fresh_schema_all_succeed() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let admin = PgPoolOptions::new()
            .connect(&url)
            .await
            .expect("test PostgreSQL should accept connections");
        for _ in 0..3 {
            let schema = format!("cipherrun_migrations_{}", uuid::Uuid::new_v4().simple());
            sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
                .execute(&admin)
                .await
                .expect("isolated migration schema should be created");
            let options = PgConnectOptions::from_str(&url)
                .expect("test PostgreSQL URL should be valid")
                .options([("search_path", schema.as_str())]);
            let mut processes = Vec::new();
            for _ in 0..6 {
                let pool = PgPoolOptions::new()
                    .max_connections(2)
                    .connect_with(options.clone())
                    .await
                    .expect("isolated schema should accept connections");
                processes.push(DatabasePool::Postgres(pool));
            }
            let results = futures::future::join_all(processes.iter().map(run_migrations)).await;
            for pool in &processes {
                pool.close().await;
            }
            sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
                .execute(&admin)
                .await
                .expect("isolated migration schema should be removed");
            for result in results {
                result.expect("every concurrent migration run should succeed");
            }
        }
        admin.close().await;
    }

    #[test]
    fn sqlite_migration_transaction_errors_name_the_transaction() {
        let error = sqlite_migration_transaction_error(sqlx::Error::PoolTimedOut);
        assert!(
            error
                .to_string()
                .contains("SQLite migration transaction failed")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn sqlite_concurrent_migrations_on_a_fresh_file_all_succeed() {
        for _ in 0..3 {
            let directory = tempfile::tempdir().expect("temporary directory should exist");
            let config = DatabaseConfig::sqlite(directory.path().join("cipherrun.db"));
            let mut processes = Vec::new();
            for _ in 0..6 {
                processes.push(
                    DatabasePool::new(&config)
                        .await
                        .expect("SQLite file should open"),
                );
            }
            let results = futures::future::join_all(processes.iter().map(run_migrations)).await;
            for pool in &processes {
                pool.close().await;
            }
            for result in results {
                result.expect("every concurrent migration run should succeed");
            }
        }
    }

    #[tokio::test]
    async fn test_migrations_with_sqlite() {
        // Use in-memory database for testing
        let pool = sqlite_pool().await;

        // Note: This test will only work if migrations directory exists
        // In a real scenario, you would have proper test fixtures

        pool.close().await;
    }

    #[tokio::test]
    async fn migration_entry_point_reports_a_missing_directory() {
        let pool = sqlite_pool().await;
        let missing = tempfile::tempdir().expect("temporary parent should exist");
        let path = missing.path().join("missing-migrations");

        let error = run_migrations_from(&pool, &path)
            .await
            .expect_err("missing migration directory should fail");

        assert!(error.to_string().contains("Migrations directory not found"));
        pool.close().await;
    }

    #[tokio::test]
    async fn mx_key_type_endpoints_are_renamed_like_the_other_endpoints() {
        let pool = sqlite_pool().await;
        run_migrations(&pool)
            .await
            .expect("migrations should succeed");
        revert_migration(&pool)
            .await
            .expect("unprobed certificate chain table revert should succeed");
        revert_migration(&pool)
            .await
            .expect("MX key type endpoint rename revert should succeed");
        let DatabasePool::Sqlite(sqlite_pool) = &pool else {
            unreachable!("SQLite pool");
        };
        sqlx::query(
            "INSERT INTO scans (scan_id, target_hostname, target_port, scan_timestamp) \
             VALUES (1, 'example.test', 25, CURRENT_TIMESTAMP)",
        )
        .execute(sqlite_pool)
        .await
        .expect("scan should be inserted");
        let labels = [
            Some("mx1.example.com RSA certificate"),
            Some("mx1.example.com (192.0.2.1) EdDSA certificate"),
            Some("mx1.example.com"),
            Some("192.0.2.1 RSA"),
            None,
        ];
        for (cert_id, endpoint) in (1_i64..).zip(labels) {
            sqlx::query(
                "INSERT INTO certificates (cert_id, fingerprint_sha256, subject, issuer, not_before, not_after) \
                 VALUES (?, ?, 'CN=a', 'CN=b', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)",
            )
            .bind(cert_id)
            .bind(format!("fingerprint-{cert_id}"))
            .execute(sqlite_pool)
            .await
            .expect("certificate should be inserted");
            sqlx::query(
                "INSERT INTO scan_certificates (scan_id, cert_id, chain_position, endpoint) \
                 VALUES (1, ?, 0, ?)",
            )
            .bind(cert_id)
            .bind(endpoint)
            .execute(sqlite_pool)
            .await
            .expect("certificate should be linked");
        }

        run_migrations(&pool)
            .await
            .expect("the rename should apply");

        let stored: Vec<Option<String>> =
            sqlx::query_scalar("SELECT endpoint FROM scan_certificates ORDER BY cert_id")
                .fetch_all(sqlite_pool)
                .await
                .expect("endpoints should be read");
        assert_eq!(
            stored,
            [
                Some("mx1.example.com RSA".to_string()),
                Some("mx1.example.com (192.0.2.1) EdDSA".to_string()),
                Some("mx1.example.com".to_string()),
                Some("192.0.2.1 RSA".to_string()),
                None,
            ]
        );
        pool.close().await;
    }

    #[tokio::test]
    async fn test_revert_sqlite_migrations_in_order() {
        let pool = sqlite_pool().await;

        run_migrations(&pool)
            .await
            .expect("migrations should succeed");

        revert_migration(&pool)
            .await
            .expect("unprobed certificate chain table revert should succeed");
        if let DatabasePool::Sqlite(sqlite_pool) = &pool {
            let tables: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM sqlite_master WHERE name = 'scan_unprobed_certificate_chains'",
            )
            .fetch_one(sqlite_pool)
            .await
            .expect("test assertion should succeed");
            assert_eq!(tables, 0);
        }

        revert_migration(&pool)
            .await
            .expect("MX key type endpoint rename revert should succeed");

        revert_migration(&pool)
            .await
            .expect("cipher enumeration flag revert should succeed");

        if let DatabasePool::Sqlite(sqlite_pool) = &pool {
            let columns = sqlx::query("PRAGMA table_info(protocols)")
                .fetch_all(sqlite_pool)
                .await
                .expect("test assertion should succeed");
            assert!(!columns.iter().any(|row| {
                row.try_get::<String, _>("name").ok().as_deref() == Some("ciphers_enumerated")
            }));
        }

        if let DatabasePool::Sqlite(sqlite_pool) = &pool {
            sqlx::query(
                "INSERT INTO scans (scan_id, target_hostname, target_port, scan_timestamp) \
                 VALUES (1, 'example.test', 443, CURRENT_TIMESTAMP)",
            )
            .execute(sqlite_pool)
            .await
            .expect("scan should be inserted");
            for endpoint in [None, Some("192.0.2.1")] {
                for statement in [
                    "INSERT INTO protocols (scan_id, protocol_name, enabled, preferred, endpoint) \
                     VALUES (1, 'TLS 1.2', TRUE, TRUE, ?)",
                    "INSERT INTO cipher_suites (scan_id, protocol_name, cipher_name, strength, endpoint) \
                     VALUES (1, 'TLS 1.2', 'TLS_AES_128_GCM_SHA256', 'high', ?)",
                    "INSERT INTO ratings (scan_id, category, score, endpoint) VALUES (1, 'overall', 90, ?)",
                ] {
                    sqlx::query(statement)
                        .bind(endpoint)
                        .execute(sqlite_pool)
                        .await
                        .expect("row should be inserted");
                }
            }
        }

        revert_migration(&pool)
            .await
            .expect("protocol, cipher and rating endpoint revert should succeed");

        if let DatabasePool::Sqlite(sqlite_pool) = &pool {
            for table in ["protocols", "cipher_suites", "ratings"] {
                let columns =
                    sqlx::query(sqlx::AssertSqlSafe(format!("PRAGMA table_info({table})")))
                        .fetch_all(sqlite_pool)
                        .await
                        .expect("test assertion should succeed");
                assert!(!columns.iter().any(|row| {
                    row.try_get::<String, _>("name").ok().as_deref() == Some("endpoint")
                }));
                // Only the aggregate row stays.
                let rows: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                    "SELECT COUNT(*) FROM {table}"
                )))
                .fetch_one(sqlite_pool)
                .await
                .expect("test assertion should succeed");
                assert_eq!(rows, 1, "{table}");
            }
        }

        if let DatabasePool::Sqlite(sqlite_pool) = &pool {
            for (endpoint, cert_id) in [(None, 1_i64), (Some("192.0.2.1"), 2)] {
                sqlx::query(
                    "INSERT INTO scans (scan_id, target_hostname, target_port, scan_timestamp) \
                     VALUES (1, 'example.test', 443, CURRENT_TIMESTAMP) ON CONFLICT DO NOTHING",
                )
                .execute(sqlite_pool)
                .await
                .expect("scan should be inserted");
                sqlx::query(
                    "INSERT INTO certificates (cert_id, fingerprint_sha256, subject, issuer, not_before, not_after) \
                     VALUES (?, ?, 'CN=a', 'CN=b', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)",
                )
                .bind(cert_id)
                .bind(format!("fingerprint-{cert_id}"))
                .execute(sqlite_pool)
                .await
                .expect("certificate should be inserted");
                sqlx::query(
                    "INSERT INTO scan_certificates (scan_id, cert_id, chain_position, endpoint) \
                     VALUES (1, ?, 0, ?)",
                )
                .bind(cert_id)
                .bind(endpoint)
                .execute(sqlite_pool)
                .await
                .expect("certificate should be linked");
            }
        }

        revert_migration(&pool)
            .await
            .expect("certificate endpoint revert should succeed");

        if let DatabasePool::Sqlite(sqlite_pool) = &pool {
            let columns = sqlx::query("PRAGMA table_info(scan_certificates)")
                .fetch_all(sqlite_pool)
                .await
                .expect("test assertion should succeed");
            assert!(!columns.iter().any(|row| {
                row.try_get::<String, _>("name").ok().as_deref() == Some("endpoint")
            }));
            // Only the representative chain stays linked.
            let linked: Vec<i64> = sqlx::query_scalar("SELECT cert_id FROM scan_certificates")
                .fetch_all(sqlite_pool)
                .await
                .expect("test assertion should succeed");
            assert_eq!(linked, [1]);
        }

        revert_migration(&pool)
            .await
            .expect("vulnerability checks revert should succeed");

        if let DatabasePool::Sqlite(sqlite_pool) = &pool {
            let columns = sqlx::query("PRAGMA table_info(scans)")
                .fetch_all(sqlite_pool)
                .await
                .expect("test assertion should succeed");
            assert!(!columns.iter().any(|row| {
                row.try_get::<String, _>("name").ok().as_deref()
                    == Some("conclusive_vulnerability_checks")
            }));
        }

        revert_migration(&pool)
            .await
            .expect("protocol uncertainty revert should succeed");

        if let DatabasePool::Sqlite(sqlite_pool) = &pool {
            let columns = sqlx::query("PRAGMA table_info(protocols)")
                .fetch_all(sqlite_pool)
                .await
                .expect("test assertion should succeed");
            assert!(!columns.iter().any(|row| {
                matches!(
                    row.try_get::<String, _>("name").ok().as_deref(),
                    Some("inconclusive" | "cipher_list_incomplete")
                )
            }));
        }

        revert_migration(&pool)
            .await
            .expect("ownership revert should succeed");

        if let DatabasePool::Sqlite(sqlite_pool) = &pool {
            let columns = sqlx::query("PRAGMA table_info(scans)")
                .fetch_all(sqlite_pool)
                .await
                .expect("test assertion should succeed");

            assert!(!columns.iter().any(|row| {
                matches!(
                    row.try_get::<String, _>("name").ok().as_deref(),
                    Some("principal_id" | "tenant_id" | "created_by_key_id")
                )
            }));
            assert!(columns.iter().any(|row| {
                row.try_get::<String, _>("name").ok().as_deref() == Some("revocation_json")
            }));
        } else {
            panic!("expected sqlite pool");
        }

        revert_migration(&pool)
            .await
            .expect("revocation revert should succeed");

        if let DatabasePool::Sqlite(sqlite_pool) = &pool {
            let columns = sqlx::query("PRAGMA table_info(scans)")
                .fetch_all(sqlite_pool)
                .await
                .expect("test assertion should succeed");
            assert!(!columns.iter().any(|row| {
                row.try_get::<String, _>("name").ok().as_deref() == Some("revocation_json")
            }));
        }

        pool.close().await;
    }

    #[tokio::test]
    async fn reverting_every_sqlite_down_migration_preserves_child_rows() {
        let pool = sqlite_pool().await;

        run_migrations(&pool)
            .await
            .expect("migrations should succeed");

        if let DatabasePool::Sqlite(sqlite_pool) = &pool {
            sqlx::query(
                r#"
                INSERT INTO scans (
                    target_hostname, target_port, scan_timestamp, overall_grade,
                    overall_score, scan_duration_ms, revocation_json, scanner_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                "#,
            )
            .bind("child.test")
            .bind(443_i32)
            .bind(chrono::Utc::now())
            .bind("A")
            .bind(95_i32)
            .bind(1200_i64)
            .bind(Some("{\"status\":\"Good\"}"))
            .bind("test")
            .execute(sqlite_pool)
            .await
            .expect("scan row should insert");

            sqlx::query(
                r#"
                INSERT INTO protocols (scan_id, protocol_name, enabled, preferred)
                VALUES (?, ?, ?, ?)
                "#,
            )
            .bind(1_i64)
            .bind("TLS 1.3")
            .bind(true)
            .bind(true)
            .execute(sqlite_pool)
            .await
            .expect("protocol row should insert");
        } else {
            panic!("expected sqlite pool");
        }

        // Every reversible migration, newest first: none of them may cascade
        // a delete or rebuild a table that loses the scan's child rows.
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let down_migrations = std::fs::read_dir(manifest.join("migrations"))
            .expect("migrations directory should list")
            .filter(|entry| {
                entry
                    .as_ref()
                    .is_ok_and(|entry| entry.file_name().to_string_lossy().ends_with(".down.sql"))
            })
            .count();
        assert!(down_migrations > 1, "reversible migrations should exist");
        for _ in 0..down_migrations {
            revert_migration(&pool)
                .await
                .expect("revert should succeed");
        }

        if let DatabasePool::Sqlite(sqlite_pool) = &pool {
            let protocol_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM protocols")
                .fetch_one(sqlite_pool)
                .await
                .expect("protocol count should query");
            assert_eq!(
                protocol_count, 1,
                "child rows should survive every down migration"
            );
        } else {
            panic!("expected sqlite pool");
        }

        pool.close().await;
    }

    #[tokio::test]
    async fn sqlite_migration_runner_orders_skips_down_and_records_success() {
        let pool = sqlite_pool().await;
        let directory = tempfile::tempdir().expect("migration directory should be created");
        std::fs::write(
            directory.path().join("20260101_002_add_value.sql"),
            "ALTER TABLE migration_records ADD COLUMN value TEXT;",
        )
        .expect("second migration should be written");
        std::fs::write(
            directory.path().join("20260101_002_add_value.down.sql"),
            "ALTER TABLE migration_records DROP COLUMN value;",
        )
        .expect("second down migration should be written");
        std::fs::write(
            directory.path().join("20260101_001_create_table.sql"),
            "CREATE TABLE migration_records (id INTEGER PRIMARY KEY);",
        )
        .expect("first migration should be written");
        std::fs::write(
            directory.path().join("20260101_001_create_table.down.sql"),
            "DROP TABLE migration_records;",
        )
        .expect("down migration should be written");

        let DatabasePool::Sqlite(sqlite_pool) = &pool else {
            panic!("expected sqlite pool");
        };
        run_migrations_from(&pool, directory.path())
            .await
            .expect("ordered migrations should succeed");
        run_sqlite_migrations_manual(sqlite_pool, directory.path())
            .await
            .expect("applied migrations should be skipped");

        let applied: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations")
            .fetch_one(sqlite_pool)
            .await
            .expect("migration records should be queryable");
        assert_eq!(applied, 2);
        let columns = sqlx::query("PRAGMA table_info(migration_records)")
            .fetch_all(sqlite_pool)
            .await
            .expect("migration table should exist");
        assert!(
            columns
                .iter()
                .any(|row| { row.try_get::<String, _>("name").ok().as_deref() == Some("value") })
        );

        revert_migration_from(&pool, directory.path())
            .await
            .expect("down migration should run");
        let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations")
            .fetch_one(sqlite_pool)
            .await
            .expect("remaining migration records should be queryable");
        assert_eq!(remaining, 1);
        let columns = sqlx::query("PRAGMA table_info(migration_records)")
            .fetch_all(sqlite_pool)
            .await
            .expect("migration table should remain");
        assert!(
            !columns
                .iter()
                .any(|row| { row.try_get::<String, _>("name").ok().as_deref() == Some("value") })
        );
        pool.close().await;
    }

    #[tokio::test]
    async fn sqlite_migration_runner_reports_invalid_paths_names_versions_and_sql() {
        let pool = sqlite_pool().await;
        let DatabasePool::Sqlite(sqlite_pool) = &pool else {
            panic!("expected sqlite pool");
        };

        let missing = tempfile::tempdir().expect("temporary parent should exist");
        let missing_path = missing.path().join("missing");
        let error = run_sqlite_migrations_manual(sqlite_pool, &missing_path)
            .await
            .expect_err("missing migration directory should fail");
        assert!(
            error
                .to_string()
                .contains("Failed to read migrations directory")
        );

        let invalid_name = tempfile::tempdir().expect("migration directory should exist");
        std::fs::write(invalid_name.path().join("invalid.sql"), "SELECT 1;")
            .expect("invalid migration should be written");
        let error = run_sqlite_migrations_manual(sqlite_pool, invalid_name.path())
            .await
            .expect_err("non-numeric migration name should fail");
        assert!(
            error
                .to_string()
                .contains("does not start with a numeric version")
        );

        let invalid_version = tempfile::tempdir().expect("migration directory should exist");
        std::fs::write(
            invalid_version
                .path()
                .join("999999999999999999999999_create.sql"),
            "SELECT 1;",
        )
        .expect("overflowing migration should be written");
        let error = run_sqlite_migrations_manual(sqlite_pool, invalid_version.path())
            .await
            .expect_err("out-of-range migration version should fail");
        assert!(
            error
                .to_string()
                .contains("Failed to parse migration version"),
            "{error}"
        );

        let invalid_sql = tempfile::tempdir().expect("migration directory should exist");
        std::fs::write(
            invalid_sql.path().join("20260101_broken.sql"),
            "CREATE TABL;",
        )
        .expect("invalid SQL migration should be written");
        let error = run_sqlite_migrations_manual(sqlite_pool, invalid_sql.path())
            .await
            .expect_err("invalid migration SQL should fail");
        assert!(error.to_string().contains("Failed to execute migration"));
        pool.close().await;
    }

    #[tokio::test]
    async fn sqlite_failed_migration_releases_its_locks_before_returning() {
        // In-memory SQLite pools share one cache, where a lock held by an
        // uncommitted run is SQLITE_LOCKED for every other connection, with no
        // busy wait. A failed run that left its rollback queued on its worker
        // made the next run, which opens another pooled connection while the
        // first is still being returned, fail with "database schema is locked".
        let failing = || {
            vec![SqlMigration {
                filename: "20260101_broken.sql".to_string(),
                sql: Cow::Borrowed("CREATE TABLE partial (id INTEGER); CREATE TABL;"),
            }]
        };

        for _ in 0..100 {
            let pool = sqlite_pool().await;
            let DatabasePool::Sqlite(sqlite_pool) = &pool else {
                panic!("expected sqlite pool");
            };
            for _ in 0..5 {
                let error = apply_sqlite_migrations(sqlite_pool, failing())
                    .await
                    .expect_err("invalid migration SQL should fail");
                assert!(
                    error.to_string().contains("Failed to execute migration"),
                    "{error}"
                );
            }
            let tables: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM sqlite_master WHERE name IN ('partial', '_sqlx_migrations')",
            )
            .fetch_one(sqlite_pool)
            .await
            .expect("schema should be readable");
            assert_eq!(tables, 0, "failed runs must leave no schema behind");
            pool.close().await;
        }
    }

    #[test]
    fn failed_sqlite_migration_error_keeps_the_cause_and_logs_a_failed_rollback() {
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        let error = failed_sqlite_migration_error(
            Err(sqlx::Error::PoolClosed),
            crate::TlsError::DatabaseError("Failed to execute migration x".to_string()),
        );
        drop(guard);

        assert!(error.to_string().contains("Failed to execute migration x"));
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = logs
            .lines()
            .map(|line| serde_json::from_str(line).expect("log line should be JSON"))
            .find(|event: &serde_json::Value| {
                event["fields"]["event_name"] == "database.migration.rollback_failed"
            })
            .expect("failed rollback should be logged");
        assert_eq!(event["level"], "WARN");
        assert_eq!(event["fields"]["operation"], "migrate");
        assert!(
            event["fields"]["error"]
                .as_str()
                .is_some_and(|text| text.contains("closed"))
        );
        assert_eq!(
            event["fields"]["migration_error"],
            "Database error: Failed to execute migration x"
        );
    }

    #[cfg(unix)]
    #[test]
    fn sqlite_migration_filename_rejects_non_utf8_path() {
        use std::os::unix::ffi::OsStrExt;

        let path = Path::new(std::ffi::OsStr::from_bytes(
            b"migrations/20260101_bad_\xff.sql",
        ));
        let error = migration_filename(path).expect_err("non-UTF8 filename should be rejected");

        assert!(error.to_string().contains("Invalid migration filename"));
    }

    #[tokio::test]
    async fn sqlite_migration_runner_reports_unreadable_files_and_record_failures() {
        let pool = sqlite_pool().await;
        let DatabasePool::Sqlite(sqlite_pool) = &pool else {
            panic!("expected sqlite pool");
        };

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let unreadable = tempfile::tempdir().expect("migration directory should be created");
            symlink(
                unreadable.path().join("missing-source.sql"),
                unreadable.path().join("20260101_unreadable.sql"),
            )
            .expect("broken migration symlink should be created");
            let error = run_sqlite_migrations_manual(sqlite_pool, unreadable.path())
                .await
                .expect_err("unreadable migration should fail");
            assert!(error.to_string().contains("Failed to read migration file"));
        }

        // macOS filesystems reject non-UTF-8 filenames with EILSEQ; Linux can
        // create them and exercises the parser's invalid-filename path.
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStringExt;

            let invalid_name = tempfile::tempdir().expect("migration directory should be created");
            let file_name = std::ffi::OsString::from_vec(vec![b'2', 0xff, b'.', b's', b'q', b'l']);
            std::fs::write(invalid_name.path().join(file_name), "SELECT 1;")
                .expect("non-UTF8 migration should be written");
            let error = run_sqlite_migrations_manual(sqlite_pool, invalid_name.path())
                .await
                .expect_err("non-UTF8 migration name should fail");
            assert!(error.to_string().contains("Invalid migration filename"));
        }

        let initialized = tempfile::tempdir().expect("migration directory should be created");
        run_sqlite_migrations_manual(sqlite_pool, initialized.path())
            .await
            .expect("migration tracking table should be initialized");
        sqlx::query(
            "CREATE TRIGGER reject_migration_record BEFORE INSERT ON _sqlx_migrations BEGIN SELECT RAISE(FAIL, 'fixture rejection'); END",
        )
        .execute(sqlite_pool)
        .await
        .expect("migration rejection trigger should be created");
        let directory = tempfile::tempdir().expect("migration directory should be created");
        std::fs::write(
            directory.path().join("20260101_record_failure.sql"),
            "CREATE TABLE migration_record_failure (id INTEGER PRIMARY KEY);",
        )
        .expect("migration should be written");
        let error = run_sqlite_migrations_manual(sqlite_pool, directory.path())
            .await
            .expect_err("migration record failure should be returned");
        assert!(error.to_string().contains("Failed to record migration"));
        pool.close().await;
    }

    #[tokio::test]
    async fn sqlite_migration_revert_requires_an_applied_migration() {
        let pool = sqlite_pool().await;
        let directory = tempfile::tempdir().expect("migration directory should be created");
        let DatabasePool::Sqlite(sqlite_pool) = &pool else {
            panic!("expected sqlite pool");
        };
        run_sqlite_migrations_manual(sqlite_pool, directory.path())
            .await
            .expect("empty migration directory should initialize tracking");
        let error = revert_sqlite_migration_manual(sqlite_pool, directory.path())
            .await
            .expect_err("empty migration history should not revert");
        assert!(error.to_string().contains("No migrations to revert"));
        pool.close().await;
    }

    #[tokio::test]
    async fn sqlite_revert_without_down_file_removes_only_the_migration_record() {
        let pool = sqlite_pool().await;
        let directory = tempfile::tempdir().expect("migration directory should be created");
        let DatabasePool::Sqlite(sqlite_pool) = &pool else {
            panic!("expected sqlite pool");
        };
        std::fs::write(
            directory.path().join("20260101_001_create_table.sql"),
            "CREATE TABLE retained_table (id INTEGER PRIMARY KEY);",
        )
        .expect("up migration should be written");

        run_sqlite_migrations_manual(sqlite_pool, directory.path())
            .await
            .expect("up migration should run");
        revert_sqlite_migration_manual(sqlite_pool, directory.path())
            .await
            .expect("missing down migration should still clear migration state");

        let table_exists: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'retained_table'",
        )
        .fetch_one(sqlite_pool)
        .await
        .expect("table existence should be queryable");
        let migration_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE version = 20260101001")
                .fetch_one(sqlite_pool)
                .await
                .expect("migration state should be queryable");
        assert_eq!(
            table_exists, 1,
            "up migration remains applied without down SQL"
        );
        assert_eq!(migration_count, 0, "migration state is removed");

        pool.close().await;
    }

    #[tokio::test]
    async fn sqlite_revert_failure_preserves_migration_state() {
        let pool = sqlite_pool().await;
        let directory = tempfile::tempdir().expect("migration directory should be created");
        let DatabasePool::Sqlite(sqlite_pool) = &pool else {
            panic!("expected sqlite pool");
        };
        std::fs::write(
            directory.path().join("20260101_001_create_table.sql"),
            "CREATE TABLE rollback_target (id INTEGER PRIMARY KEY);",
        )
        .expect("up migration should be written");
        std::fs::write(
            directory.path().join("20260101_001_create_table.down.sql"),
            "DROP TABLE missing_rollback_target;",
        )
        .expect("invalid down migration should be written");

        run_sqlite_migrations_manual(sqlite_pool, directory.path())
            .await
            .expect("up migration should run");
        let error = revert_sqlite_migration_manual(sqlite_pool, directory.path())
            .await
            .expect_err("invalid down SQL should fail");
        assert!(
            error
                .to_string()
                .contains("Failed to execute down migration")
        );

        let migration_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE version = 20260101001")
                .fetch_one(sqlite_pool)
                .await
                .expect("migration state should be queryable");
        assert_eq!(
            migration_count, 1,
            "failed rollback must retain migration state"
        );

        pool.close().await;
    }

    /// A down script that fails part-way is rolled back whole: the schema and
    /// the migration record stay as they were, so the revert can be retried.
    #[tokio::test]
    async fn sqlite_revert_rolls_back_a_partly_failed_down_migration() {
        let pool = sqlite_pool().await;
        let directory = tempfile::tempdir().expect("migration directory should be created");
        let DatabasePool::Sqlite(sqlite_pool) = &pool else {
            panic!("expected sqlite pool");
        };
        std::fs::write(
            directory.path().join("20260101_001_create_table.sql"),
            "CREATE TABLE rollback_target (id INTEGER PRIMARY KEY);",
        )
        .expect("up migration should be written");
        std::fs::write(
            directory.path().join("20260101_001_create_table.down.sql"),
            "DROP TABLE rollback_target; DROP TABLE missing_rollback_target;",
        )
        .expect("partly failing down migration should be written");

        run_sqlite_migrations_manual(sqlite_pool, directory.path())
            .await
            .expect("up migration should run");
        revert_sqlite_migration_manual(sqlite_pool, directory.path())
            .await
            .expect_err("the failing statement should fail the revert");

        let table_exists: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'rollback_target'",
        )
        .fetch_one(sqlite_pool)
        .await
        .expect("schema should be queryable");
        assert_eq!(table_exists, 1, "the first down statement is rolled back");
        let foreign_keys: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(sqlite_pool)
            .await
            .expect("pragma should be readable");
        assert_eq!(foreign_keys, 1, "foreign keys are enforced again");

        pool.close().await;
    }

    /// A down script that would leave dangling references fails the foreign
    /// key check before COMMIT and is rolled back with its migration record.
    #[tokio::test]
    async fn sqlite_revert_rolls_back_a_down_migration_leaving_dangling_references() {
        let pool = sqlite_pool().await;
        let directory = tempfile::tempdir().expect("migration directory should be created");
        let DatabasePool::Sqlite(sqlite_pool) = &pool else {
            panic!("expected sqlite pool");
        };
        std::fs::write(
            directory.path().join("20260101_001_create_tables.sql"),
            "CREATE TABLE fk_parent (id INTEGER PRIMARY KEY);
             CREATE TABLE fk_child (id INTEGER PRIMARY KEY, parent_id INTEGER NOT NULL REFERENCES fk_parent(id));
             INSERT INTO fk_parent (id) VALUES (1);
             INSERT INTO fk_child (id, parent_id) VALUES (7, 1);",
        )
        .expect("up migration should be written");
        std::fs::write(
            directory.path().join("20260101_001_create_tables.down.sql"),
            "DELETE FROM fk_parent;",
        )
        .expect("dangling down migration should be written");

        run_sqlite_migrations_manual(sqlite_pool, directory.path())
            .await
            .expect("up migration should run");
        let error = revert_sqlite_migration_manual(sqlite_pool, directory.path())
            .await
            .expect_err("dangling references should fail the revert");
        let message = error.to_string();
        assert!(message.contains("1 foreign key violation(s)"), "{message}");
        assert!(message.contains("fk_child row 7"), "{message}");
        assert!(message.contains("missing fk_parent row"), "{message}");

        let parents: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM fk_parent")
            .fetch_one(sqlite_pool)
            .await
            .expect("parent table should be queryable");
        assert_eq!(parents, 1, "the down script is rolled back");
        let recorded: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE version = 20260101001")
                .fetch_one(sqlite_pool)
                .await
                .expect("migration table should be queryable");
        assert_eq!(recorded, 1, "the migration record is kept");

        pool.close().await;
    }

    #[tokio::test]
    async fn sqlite_revocation_json_revert_reports_missing_scans_table() {
        let pool = sqlite_pool().await;
        let DatabasePool::Sqlite(sqlite_pool) = &pool else {
            panic!("expected sqlite pool");
        };
        let directory = tempfile::tempdir().expect("migration directory should be created");
        run_sqlite_migrations_manual(sqlite_pool, directory.path())
            .await
            .expect("migration tracking table should be initialized");
        sqlx::query(
            "INSERT INTO _sqlx_migrations (version, description, success, execution_time, checksum) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(20250109008_i64)
        .bind("20250109_008_add_revocation_json.sql")
        .bind(true)
        .bind(0_i64)
        .bind(vec![0_u8; 16])
        .execute(sqlite_pool)
        .await
        .expect("special migration record should be created");

        let error = revert_sqlite_migration_manual(sqlite_pool, directory.path())
            .await
            .expect_err("revert should fail when its source table is missing");

        assert!(
            error
                .to_string()
                .contains("Failed to revert revocation_json SQLite migration")
        );
        let remaining: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE version = 20250109008")
                .fetch_one(sqlite_pool)
                .await
                .expect("failed revert should preserve its migration record");
        assert_eq!(remaining, 1);
        pool.close().await;
    }

    #[tokio::test]
    async fn sqlite_revert_without_migration_table_reports_database_error() {
        let pool = sqlite_pool().await;
        let DatabasePool::Sqlite(sqlite_pool) = &pool else {
            panic!("expected sqlite pool");
        };
        let directory = tempfile::tempdir().expect("migration directory should be created");

        let error = revert_sqlite_migration_manual(sqlite_pool, directory.path())
            .await
            .expect_err("missing migration table should fail");
        assert!(
            error
                .to_string()
                .contains("Failed to query migrations table")
        );

        pool.close().await;
    }

    #[tokio::test]
    async fn sqlite_migrations_report_read_only_tracking_table_failure() {
        use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

        let directory = tempfile::tempdir().expect("SQLite test directory should be created");
        let database_path = directory.path().join("read-only.sqlite");
        std::fs::File::create(&database_path).expect("SQLite database file should be created");
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(&database_path)
                    .read_only(true)
                    .create_if_missing(false),
            )
            .await
            .expect("read-only SQLite database should connect");
        let migrations = tempfile::tempdir().expect("migration directory should be created");

        let error = run_sqlite_migrations_manual(&pool, migrations.path())
            .await
            .expect_err("read-only database should reject migration tracking setup");

        assert!(
            error
                .to_string()
                .contains("Failed to create migrations table")
        );
        pool.close().await;
    }

    #[tokio::test]
    async fn sqlite_migration_runner_reports_tracking_table_query_failure() {
        let pool = sqlite_pool().await;
        let DatabasePool::Sqlite(sqlite_pool) = &pool else {
            panic!("expected sqlite pool");
        };
        sqlx::query("CREATE TABLE _sqlx_migrations (invalid_column INTEGER)")
            .execute(sqlite_pool)
            .await
            .expect("malformed tracking table should be created");
        let migrations = tempfile::tempdir().expect("migration directory should be created");
        std::fs::write(
            migrations.path().join("20260101_create_table.sql"),
            "CREATE TABLE migration_records (id INTEGER PRIMARY KEY);",
        )
        .expect("migration should be written");

        let error = run_sqlite_migrations_manual(sqlite_pool, migrations.path())
            .await
            .expect_err("malformed migration tracking table should fail the status query");

        assert!(
            error
                .to_string()
                .contains("Failed to check migration status")
        );
        pool.close().await;
    }

    #[tokio::test]
    async fn sqlite_migration_revert_reports_unreadable_down_migration() {
        let pool = sqlite_pool().await;
        let DatabasePool::Sqlite(sqlite_pool) = &pool else {
            panic!("expected sqlite pool");
        };
        let migrations = tempfile::tempdir().expect("migration directory should be created");
        std::fs::create_dir(migrations.path().join("20260101_create_table.down.sql"))
            .expect("directory occupying the down migration path should be created");
        run_sqlite_migrations_manual(sqlite_pool, migrations.path())
            .await
            .expect("tracking table should be initialized");
        sqlx::query(
            "INSERT INTO _sqlx_migrations (version, description, success, execution_time, checksum) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(20260101001_i64)
        .bind("20260101_create_table.sql")
        .bind(true)
        .bind(0_i64)
        .bind(vec![0_u8; 16])
        .execute(sqlite_pool)
        .await
        .expect("migration record should be created");

        let error = revert_sqlite_migration_manual(sqlite_pool, migrations.path())
            .await
            .expect_err("unreadable down migration should fail");

        assert!(error.to_string().contains("Failed to read down migration"));
        pool.close().await;
    }

    #[tokio::test]
    async fn sqlite_migration_revert_reports_record_removal_failure() {
        let pool = sqlite_pool().await;
        let DatabasePool::Sqlite(sqlite_pool) = &pool else {
            panic!("expected sqlite pool");
        };
        let migrations = tempfile::tempdir().expect("migration directory should be created");
        run_sqlite_migrations_manual(sqlite_pool, migrations.path())
            .await
            .expect("tracking table should be initialized");
        sqlx::query(
            "INSERT INTO _sqlx_migrations (version, description, success, execution_time, checksum) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(20260101001_i64)
        .bind("20260101_create_table.sql")
        .bind(true)
        .bind(0_i64)
        .bind(vec![0_u8; 16])
        .execute(sqlite_pool)
        .await
        .expect("migration record should be created");
        sqlx::query(
            "CREATE TRIGGER reject_migration_revert BEFORE DELETE ON _sqlx_migrations BEGIN SELECT RAISE(FAIL, 'fixture rejection'); END",
        )
        .execute(sqlite_pool)
        .await
        .expect("migration rejection trigger should be created");

        let error = revert_sqlite_migration_manual(sqlite_pool, migrations.path())
            .await
            .expect_err("migration record removal failure should be returned");

        assert!(
            error
                .to_string()
                .contains("Failed to remove migration record")
        );
        pool.close().await;
    }
}
