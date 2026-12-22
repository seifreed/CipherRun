// Database Connection Pool
// Manages PostgreSQL and SQLite connection pools with sqlx

use crate::db::config::{DatabaseConfig, DatabaseType};
use sqlx::{ConnectOptions, Pool, Postgres, Row, SqlSafeStr, Sqlite};
use std::str::FromStr;
use std::time::{Duration, Instant};

/// Sanitize a SQL identifier (table name, column name) to prevent injection.
///
/// Only allows alphanumeric characters and underscores.
/// Panics on invalid identifiers — these are programming errors since
/// table/column names should be hardcoded, never from user input.
#[inline]
fn sanitize_identifier(ident: &str) -> String {
    // Reject empty or overly long identifiers
    assert!(
        !ident.is_empty() && ident.len() <= 128,
        "SQL identifier rejected: length {} (must be 1-128 chars)",
        ident.len()
    );

    // Only allow alphanumeric and underscore
    assert!(
        ident.chars().all(|c| c.is_alphanumeric() || c == '_'),
        "SQL identifier rejected: '{}' (only alphanumeric and underscore allowed)",
        ident
    );

    ident.to_string()
}

/// Sanitize multiple identifiers for use in column list
#[inline]
fn sanitize_identifiers(idents: &[&str]) -> String {
    idents
        .iter()
        .map(|id| sanitize_identifier(id))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Sanitize a comma-separated column list in SELECT statements
#[inline]
fn sanitize_select_columns(columns: &str) -> String {
    columns
        .split(',')
        .map(|col| sanitize_identifier(col.trim()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// QueryBuilder that handles placeholder syntax differences between databases.
/// PostgreSQL uses $1, $2, $3... while SQLite uses ?, ?, ?...
#[derive(Debug, Clone)]
pub struct QueryBuilder {
    db_type: DatabaseType,
    param_count: usize,
}

impl QueryBuilder {
    /// Create a new query builder for the given database type
    pub fn new(db_type: DatabaseType) -> Self {
        Self {
            db_type,
            param_count: 0,
        }
    }

    /// Get the next placeholder for the current database type
    pub fn placeholder(&mut self) -> String {
        self.param_count += 1;
        match self.db_type {
            DatabaseType::Postgres => format!("${}", self.param_count),
            DatabaseType::Sqlite => "?".to_string(),
        }
    }

    /// Generate N placeholders separated by commas
    pub fn placeholders(&mut self, count: usize) -> String {
        (0..count)
            .map(|_| self.placeholder())
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Reset the placeholder counter
    pub fn reset(&mut self) {
        self.param_count = 0;
    }

    /// Build an INSERT query with the correct placeholders
    ///
    /// # Security
    /// Table and column names are validated to prevent SQL injection.
    /// Only alphanumeric characters and underscores are allowed.
    /// Returns the query string (invalid identifiers result in empty strings which cause SQL errors).
    pub fn insert_query(&mut self, table: &str, columns: &[&str]) -> String {
        self.reset();
        let cols = sanitize_identifiers(columns);
        let placeholders = self.placeholders(columns.len());
        format!(
            "INSERT INTO {} ({}) VALUES ({})",
            sanitize_identifier(table),
            cols,
            placeholders
        )
    }

    /// Build an INSERT query with RETURNING clause (Postgres) or without (SQLite)
    ///
    /// # Security
    /// Table and column names are validated to prevent SQL injection.
    pub fn insert_returning_query(
        &mut self,
        table: &str,
        columns: &[&str],
        returning_col: &str,
    ) -> String {
        self.reset();
        let cols = sanitize_identifiers(columns);
        let placeholders = self.placeholders(columns.len());
        match self.db_type {
            DatabaseType::Postgres => format!(
                "INSERT INTO {} ({}) VALUES ({}) RETURNING {}",
                sanitize_identifier(table),
                cols,
                placeholders,
                sanitize_identifier(returning_col)
            ),
            DatabaseType::Sqlite => {
                format!(
                    "INSERT INTO {} ({}) VALUES ({})",
                    sanitize_identifier(table),
                    cols,
                    placeholders
                )
            }
        }
    }

    /// Build an INSERT ... ON CONFLICT DO NOTHING query with RETURNING clause.
    ///
    /// On conflict with `conflict_col`, the row is not inserted. For Postgres,
    /// the RETURNING clause returns the ID. For SQLite, uses INSERT OR IGNORE.
    ///
    /// # Security
    /// Table and column names are validated to prevent SQL injection.
    pub fn insert_on_conflict_do_nothing_query(
        &mut self,
        table: &str,
        columns: &[&str],
        conflict_col: &str,
        returning_col: &str,
    ) -> String {
        self.reset();
        let cols = sanitize_identifiers(columns);
        let placeholders = self.placeholders(columns.len());
        match self.db_type {
            DatabaseType::Postgres => format!(
                "INSERT INTO {} ({}) VALUES ({}) ON CONFLICT ({}) DO NOTHING RETURNING {}",
                sanitize_identifier(table),
                cols,
                placeholders,
                sanitize_identifier(conflict_col),
                sanitize_identifier(returning_col)
            ),
            DatabaseType::Sqlite => {
                format!(
                    "INSERT OR IGNORE INTO {} ({}) VALUES ({})",
                    sanitize_identifier(table),
                    cols,
                    placeholders
                )
            }
        }
    }

    /// Build a SELECT query with WHERE clause
    ///
    /// # Security
    /// Table and column names are validated to prevent SQL injection.
    /// For multiple columns, pass them as comma-separated string.
    pub fn select_where_query(&mut self, table: &str, columns: &str, where_col: &str) -> String {
        self.reset();
        let placeholder = self.placeholder();
        format!(
            "SELECT {} FROM {} WHERE {} = {}",
            sanitize_select_columns(columns),
            sanitize_identifier(table),
            sanitize_identifier(where_col),
            placeholder
        )
    }

    /// Build a batch INSERT query with multiple VALUES clauses
    ///
    /// Performance optimization: Generates a single INSERT with multiple value sets
    /// instead of executing N separate INSERT statements.
    ///
    /// Example output (Postgres):
    ///   INSERT INTO table (col1, col2) VALUES ($1, $2), ($3, $4), ($5, $6)
    ///
    /// Example output (SQLite):
    ///   INSERT INTO table (col1, col2) VALUES (?, ?), (?, ?), (?, ?)
    pub fn batch_insert_query(
        &mut self,
        table: &str,
        columns: &[&str],
        row_count: usize,
    ) -> String {
        self.reset();
        let cols = sanitize_identifiers(columns);

        // Build multiple value sets: (?, ?), (?, ?), ...
        let value_sets: Vec<String> = (0..row_count)
            .map(|_| {
                let placeholders = self.placeholders(columns.len());
                format!("({})", placeholders)
            })
            .collect();

        format!(
            "INSERT INTO {} ({}) VALUES {}",
            sanitize_identifier(table),
            cols,
            value_sets.join(", ")
        )
    }
}

/// Database pool enum supporting both PostgreSQL and SQLite
#[derive(Clone)]
pub enum DatabasePool {
    Postgres(Pool<Postgres>),
    Sqlite(Pool<Sqlite>),
}

impl DatabasePool {
    /// Create a new database pool from configuration
    pub async fn new(config: &DatabaseConfig) -> crate::Result<Self> {
        let started = Instant::now();
        #[cfg(not(feature = "db-postgres"))]
        if matches!(config.db_type, DatabaseType::Postgres) {
            return Err(crate::TlsError::ConfigError {
                message: "PostgreSQL support requires the `db-postgres` feature".to_string(),
            });
        }
        #[cfg(not(feature = "db-sqlite"))]
        if matches!(config.db_type, DatabaseType::Sqlite) {
            return Err(crate::TlsError::ConfigError {
                message: "SQLite support requires the `db-sqlite` feature".to_string(),
            });
        }

        let pool = match config.db_type {
            DatabaseType::Postgres => {
                Self::connect_postgres(config, crate::constants::DB_ACQUIRE_TIMEOUT).await?
            }
            DatabaseType::Sqlite => {
                let connection_string = config.connection_string()?;

                // Use sqlx's built-in URI parsing for SQLite connections
                // This properly handles both file paths and special SQLite URIs
                let connect_options =
                    sqlx::sqlite::SqliteConnectOptions::from_str(&connection_string)
                        .map_err(|e| {
                            crate::TlsError::DatabaseError(format!(
                                "Failed to parse SQLite connection string: {}",
                                e
                            ))
                        })?
                        .create_if_missing(true)
                        // Enable WAL mode for better concurrency:
                        // - Multiple readers can work concurrently
                        // - Writers don't block readers
                        // - This is essential for a connection pool > 1
                        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
                        // Set busy timeout for write operations
                        // This allows waiting instead of immediately failing on lock contention
                        .busy_timeout(crate::constants::DB_BUSY_TIMEOUT)
                        .disable_statement_logging();

                let pool = sqlx::sqlite::SqlitePoolOptions::new()
                    // Allow multiple connections for read concurrency
                    // With WAL mode, readers don't block writers
                    // This prevents the system from blocking if one connection is slow
                    .max_connections(5)
                    .acquire_timeout(crate::constants::DB_ACQUIRE_TIMEOUT)
                    .connect_with(connect_options)
                    .await
                    .map_err(|e| {
                        crate::TlsError::DatabaseError(format!("SQLite connection failed: {}", e))
                    })?;

                DatabasePool::Sqlite(pool)
            }
        };

        #[rustfmt::skip]
        tracing::info!(event_name = "database.pool.connected", operation = "connect", database_backend = match pool.db_type() { DatabaseType::Postgres => "postgres", DatabaseType::Sqlite => "sqlite" }, duration_ms = elapsed_millis_to_u64(started.elapsed().as_millis()), outcome = "connected", "Database pool connected");

        Ok(pool)
    }

    async fn connect_postgres(
        config: &DatabaseConfig,
        acquire_timeout: Duration,
    ) -> crate::Result<Self> {
        let connection_string = config.connection_string()?;
        let max_connections = config.max_connections.unwrap_or(10);
        if max_connections == 0 {
            return Err(crate::TlsError::DatabaseError(
                "max_connections must be greater than 0".to_string(),
            ));
        }

        let connect_options = postgres_connect_options(&connection_string)?;
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(acquire_timeout)
            .connect_with(connect_options)
            .await
            .map_err(|e| {
                crate::TlsError::DatabaseError(format!("PostgreSQL connection failed: {e}"))
            })?;

        Ok(Self::Postgres(pool))
    }

    /// Run a simple health check query (`SELECT 1`) against the database
    pub async fn health_check(&self) -> crate::Result<()> {
        match self {
            DatabasePool::Postgres(pool) => {
                sqlx::query("SELECT 1").fetch_one(pool).await.map_err(|e| {
                    crate::TlsError::DatabaseError(format!("Database health check failed: {}", e))
                })?;
            }
            DatabasePool::Sqlite(pool) => {
                sqlx::query("SELECT 1").fetch_one(pool).await.map_err(|e| {
                    crate::TlsError::DatabaseError(format!("Database health check failed: {}", e))
                })?;
            }
        }
        Ok(())
    }

    /// Query top scanned domains from the last 30 days.
    ///
    /// Domains with the same scan count rank by most recent scan, then name,
    /// so the `limit` cut is deterministic.
    pub async fn get_top_domains(
        &self,
        limit: i64,
    ) -> crate::Result<Vec<(String, i64, chrono::DateTime<chrono::Utc>)>> {
        match self {
            DatabasePool::Postgres(pool) => {
                let rows = sqlx::query(
                    r#"
                    SELECT target_hostname, COUNT(*) as scan_count,
                           MAX(scan_timestamp) as last_scan
                    FROM scans
                    WHERE scan_timestamp > NOW() - INTERVAL '30 days'
                    GROUP BY target_hostname
                    ORDER BY scan_count DESC, last_scan DESC, target_hostname ASC
                    LIMIT $1
                    "#,
                )
                .bind(limit)
                .fetch_all(pool)
                .await
                .map_err(|e| {
                    crate::TlsError::DatabaseError(format!("Failed to query top domains: {}", e))
                })?;

                rows.into_iter()
                    .map(|row| {
                        let count = decode_top_domain_count(row.try_get("scan_count"), false)?;
                        Ok((
                            row.try_get::<String, _>("target_hostname").map_err(|e| {
                                crate::TlsError::DatabaseError(format!(
                                    "Invalid top domain field target_hostname: {}",
                                    e
                                ))
                            })?,
                            count,
                            row.try_get::<chrono::DateTime<chrono::Utc>, _>("last_scan")
                                .map_err(|e| {
                                    crate::TlsError::DatabaseError(format!(
                                        "Invalid top domain field last_scan: {}",
                                        e
                                    ))
                                })?,
                        ))
                    })
                    .collect()
            }
            DatabasePool::Sqlite(pool) => {
                // datetime() normalises RFC 3339 and SQLite timestamp text for
                // the window comparison but yields NULL for unparseable text.
                // Keep those rows and surface them as last_scan so the decoder
                // reports the corrupt value instead of silently dropping it.
                let rows = sqlx::query(
                    r#"
                    SELECT target_hostname, COUNT(*) as scan_count,
                           COALESCE(MAX(CASE WHEN datetime(scan_timestamp) IS NULL
                                             THEN scan_timestamp END),
                                    MAX(scan_timestamp)) as last_scan
                    FROM scans
                    WHERE datetime(scan_timestamp) IS NULL
                       OR datetime(scan_timestamp) > datetime('now', '-30 days')
                    GROUP BY target_hostname
                    ORDER BY scan_count DESC, last_scan DESC, target_hostname ASC
                    LIMIT ?
                    "#,
                )
                .bind(limit)
                .fetch_all(pool)
                .await
                .map_err(|e| {
                    crate::TlsError::DatabaseError(format!("Failed to query top domains: {}", e))
                })?;

                rows.into_iter()
                    .map(|row| {
                        let count = decode_top_domain_count(row.try_get("scan_count"), false)?;
                        Ok((
                            row.try_get::<String, _>("target_hostname").map_err(|e| {
                                crate::TlsError::DatabaseError(format!(
                                    "Invalid top domain field target_hostname: {}",
                                    e
                                ))
                            })?,
                            count,
                            row.try_get::<chrono::DateTime<chrono::Utc>, _>("last_scan")
                                .map_err(|e| {
                                    crate::TlsError::DatabaseError(format!(
                                        "Invalid top domain field last_scan: {}",
                                        e
                                    ))
                                })?,
                        ))
                    })
                    .collect()
            }
        }
    }

    pub async fn get_top_domains_for_owner(
        &self,
        limit: i64,
        principal_id: &str,
        tenant_id: Option<&str>,
    ) -> crate::Result<Vec<(String, i64, chrono::DateTime<chrono::Utc>)>> {
        match self {
            DatabasePool::Postgres(pool) => {
                let rows = sqlx::query(
                    r#"
                    SELECT target_hostname, COUNT(*) AS scan_count, MAX(scan_timestamp) AS last_scan
                    FROM scans
                    WHERE scan_timestamp > NOW() - INTERVAL '30 days'
                      AND principal_id = $1 AND tenant_id IS NOT DISTINCT FROM $2
                    GROUP BY target_hostname
                    ORDER BY scan_count DESC, last_scan DESC, target_hostname ASC LIMIT $3
                    "#,
                )
                .bind(principal_id)
                .bind(tenant_id)
                .bind(limit)
                .fetch_all(pool)
                .await
                .map_err(|e| {
                    crate::TlsError::DatabaseError(format!(
                        "Failed to query owned top domains: {e}"
                    ))
                })?;
                rows.into_iter()
                    .map(|row| {
                        let count = decode_top_domain_count(row.try_get("scan_count"), true)?;
                        let domain = row.try_get("target_hostname").map_err(|e| {
                            crate::TlsError::DatabaseError(format!(
                                "Invalid owned top domain name: {e}"
                            ))
                        })?;
                        let last_scan = row.try_get("last_scan").map_err(|e| {
                            crate::TlsError::DatabaseError(format!(
                                "Invalid owned top domain timestamp: {e}"
                            ))
                        })?;
                        Ok((domain, count, last_scan))
                    })
                    .collect()
            }
            DatabasePool::Sqlite(pool) => {
                let rows = sqlx::query(
                    r#"
                    SELECT target_hostname, COUNT(*) AS scan_count,
                           COALESCE(MAX(CASE WHEN datetime(scan_timestamp) IS NULL
                                             THEN scan_timestamp END),
                                    MAX(scan_timestamp)) AS last_scan
                    FROM scans
                    WHERE (datetime(scan_timestamp) IS NULL
                           OR datetime(scan_timestamp) > datetime('now', '-30 days'))
                      AND principal_id = ? AND tenant_id IS ?
                    GROUP BY target_hostname
                    ORDER BY scan_count DESC, last_scan DESC, target_hostname ASC LIMIT ?
                    "#,
                )
                .bind(principal_id)
                .bind(tenant_id)
                .bind(limit)
                .fetch_all(pool)
                .await
                .map_err(|e| {
                    crate::TlsError::DatabaseError(format!(
                        "Failed to query owned top domains: {e}"
                    ))
                })?;
                rows.into_iter()
                    .map(|row| {
                        let count = decode_top_domain_count(row.try_get("scan_count"), true)?;
                        let domain = row.try_get("target_hostname").map_err(|e| {
                            crate::TlsError::DatabaseError(format!(
                                "Invalid owned top domain name: {e}"
                            ))
                        })?;
                        let last_scan = row.try_get("last_scan").map_err(|e| {
                            crate::TlsError::DatabaseError(format!(
                                "Invalid owned top domain timestamp: {e}"
                            ))
                        })?;
                        Ok((domain, count, last_scan))
                    })
                    .collect()
            }
        }
    }

    /// Get database type
    pub fn db_type(&self) -> DatabaseType {
        match self {
            DatabasePool::Postgres(_) => DatabaseType::Postgres,
            DatabasePool::Sqlite(_) => DatabaseType::Sqlite,
        }
    }

    /// Close the connection pool
    pub async fn close(&self) {
        match self {
            DatabasePool::Postgres(pool) => pool.close().await,
            DatabasePool::Sqlite(pool) => pool.close().await,
        }
    }

    /// Create a QueryBuilder for this pool's database type
    pub fn query_builder(&self) -> QueryBuilder {
        QueryBuilder::new(self.db_type())
    }

    /// Execute an INSERT and return the last inserted ID.
    /// Handles the differences between Postgres RETURNING and SQLite last_insert_rowid()
    pub async fn execute_insert_returning(
        &self,
        query: impl SqlSafeStr,
        bindings: Vec<BindValue>,
    ) -> crate::Result<i64> {
        let query = query.into_sql_str();
        match self {
            DatabasePool::Postgres(pool) => {
                let mut q = sqlx::query(query.clone());
                for binding in bindings {
                    q = binding.bind_postgres(q);
                }
                let row = q.fetch_one(pool).await.map_err(|e| {
                    crate::TlsError::DatabaseError(format!("Insert query failed: {}", e))
                })?;
                Ok(row.get::<i64, _>(0))
            }
            DatabasePool::Sqlite(pool) => {
                let mut q = sqlx::query(query);
                for binding in bindings {
                    q = binding.bind_sqlite(q);
                }
                let result = q.execute(pool).await.map_err(|e| {
                    crate::TlsError::DatabaseError(format!("Insert query failed: {}", e))
                })?;
                Ok(result.last_insert_rowid())
            }
        }
    }

    /// Execute an `INSERT ... ON CONFLICT DO NOTHING` and return the inserted ID,
    /// or `None` when the row already existed and no insert occurred.
    ///
    /// Unlike [`Self::execute_insert_returning`], this distinguishes the conflict
    /// case on both backends: Postgres returns no row (the `RETURNING` clause is
    /// empty on conflict) and SQLite reports zero rows affected. Returning the
    /// SQLite connection's `last_insert_rowid()` on a conflict would yield a stale
    /// ID belonging to a previous insert on that connection, so callers must treat
    /// `None` as "look up the existing row".
    pub async fn execute_insert_on_conflict_returning(
        &self,
        query: impl SqlSafeStr,
        bindings: Vec<BindValue>,
    ) -> crate::Result<Option<i64>> {
        let query = query.into_sql_str();
        match self {
            DatabasePool::Postgres(pool) => {
                let mut q = sqlx::query(query.clone());
                for binding in bindings {
                    q = binding.bind_postgres(q);
                }
                let row = q.fetch_optional(pool).await.map_err(|e| {
                    crate::TlsError::DatabaseError(format!("Insert query failed: {}", e))
                })?;
                Ok(row.map(|r| r.get::<i64, _>(0)))
            }
            DatabasePool::Sqlite(pool) => {
                let mut q = sqlx::query(query);
                for binding in bindings {
                    q = binding.bind_sqlite(q);
                }
                let result = q.execute(pool).await.map_err(|e| {
                    crate::TlsError::DatabaseError(format!("Insert query failed: {}", e))
                })?;
                if result.rows_affected() == 0 {
                    Ok(None)
                } else {
                    Ok(Some(result.last_insert_rowid()))
                }
            }
        }
    }

    /// Execute a simple query without returning a value
    pub async fn execute(
        &self,
        query: impl SqlSafeStr,
        bindings: Vec<BindValue>,
    ) -> crate::Result<()> {
        let query = query.into_sql_str();
        match self {
            DatabasePool::Postgres(pool) => {
                let mut q = sqlx::query(query.clone());
                for binding in bindings {
                    q = binding.bind_postgres(q);
                }
                q.execute(pool)
                    .await
                    .map_err(|e| crate::TlsError::DatabaseError(format!("Query failed: {}", e)))?;
            }
            DatabasePool::Sqlite(pool) => {
                let mut q = sqlx::query(query);
                for binding in bindings {
                    q = binding.bind_sqlite(q);
                }
                q.execute(pool)
                    .await
                    .map_err(|e| crate::TlsError::DatabaseError(format!("Query failed: {}", e)))?;
            }
        }
        Ok(())
    }

    /// Execute a SELECT query and return optional row with single i64 column
    pub async fn fetch_optional_id(
        &self,
        query: impl SqlSafeStr,
        bindings: Vec<BindValue>,
    ) -> crate::Result<Option<i64>> {
        let query = query.into_sql_str();
        match self {
            DatabasePool::Postgres(pool) => {
                let mut q = sqlx::query(query.clone());
                for binding in bindings {
                    q = binding.bind_postgres(q);
                }
                let row = q
                    .fetch_optional(pool)
                    .await
                    .map_err(|e| crate::TlsError::DatabaseError(format!("Query failed: {}", e)))?;
                Ok(row.map(|r| r.get::<i64, _>(0)))
            }
            DatabasePool::Sqlite(pool) => {
                let mut q = sqlx::query(query);
                for binding in bindings {
                    q = binding.bind_sqlite(q);
                }
                let row = q
                    .fetch_optional(pool)
                    .await
                    .map_err(|e| crate::TlsError::DatabaseError(format!("Query failed: {}", e)))?;
                Ok(row.map(|r| r.get::<i64, _>(0)))
            }
        }
    }
}

fn decode_top_domain_count(
    result: std::result::Result<i64, sqlx::Error>,
    owner_scoped: bool,
) -> crate::Result<i64> {
    result.map_err(|error| {
        let message = if owner_scoped {
            format!("Invalid owned top domain count: {error}")
        } else {
            format!("Invalid top domain field scan_count: {error}")
        };
        crate::TlsError::DatabaseError(message)
    })
}

fn elapsed_millis_to_u64(millis: u128) -> u64 {
    u64::try_from(millis).unwrap_or(u64::MAX)
}

fn postgres_connect_options(
    connection_string: &str,
) -> crate::Result<sqlx::postgres::PgConnectOptions> {
    sqlx::postgres::PgConnectOptions::from_str(connection_string)
        .map(|options| options.disable_statement_logging())
        .map_err(|_| {
            crate::TlsError::DatabaseError("PostgreSQL connection options are invalid".to_string())
        })
}

/// Enum to hold different bind value types for database-agnostic query binding
#[derive(Debug, Clone)]
pub enum BindValue {
    Int64(i64),
    Int32(i32),
    Int16(i16),
    String(String),
    Bool(bool),
    OptInt32(Option<i32>),
    OptString(Option<String>),
    OptBytes(Option<Vec<u8>>),
    DateTime(chrono::DateTime<chrono::Utc>),
}

impl BindValue {
    /// Bind this value to a Postgres query
    fn bind_postgres<'q>(
        self,
        query: sqlx::query::Query<'q, Postgres, sqlx::postgres::PgArguments>,
    ) -> sqlx::query::Query<'q, Postgres, sqlx::postgres::PgArguments> {
        match self {
            BindValue::Int64(v) => query.bind(v),
            BindValue::Int32(v) => query.bind(v),
            BindValue::Int16(v) => query.bind(v),
            BindValue::String(v) => query.bind(v),
            BindValue::Bool(v) => query.bind(v),
            BindValue::OptInt32(v) => query.bind(v),
            BindValue::OptString(v) => query.bind(v),
            BindValue::OptBytes(v) => query.bind(v),
            BindValue::DateTime(v) => query.bind(v),
        }
    }

    /// Bind this value to a SQLite query
    fn bind_sqlite<'q>(
        self,
        query: sqlx::query::Query<'q, Sqlite, sqlx::sqlite::SqliteArguments>,
    ) -> sqlx::query::Query<'q, Sqlite, sqlx::sqlite::SqliteArguments> {
        match self {
            BindValue::Int64(v) => query.bind(v),
            BindValue::Int32(v) => query.bind(v),
            BindValue::Int16(v) => query.bind(v as i32), // SQLite stores as i32
            BindValue::String(v) => query.bind(v),
            BindValue::Bool(v) => query.bind(v),
            BindValue::OptInt32(v) => query.bind(v),
            BindValue::OptString(v) => query.bind(v),
            BindValue::OptBytes(v) => query.bind(v),
            BindValue::DateTime(v) => query.bind(v),
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "db-sqlite")]
    use std::path::PathBuf;
    #[cfg(feature = "db-postgres")]
    use std::{
        io::Write,
        sync::{Arc, Mutex},
    };

    #[cfg(feature = "db-postgres")]
    #[derive(Clone)]
    struct CapturedOutput(Arc<Mutex<Vec<u8>>>);

    #[cfg(feature = "db-postgres")]
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedOutput {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    #[cfg(feature = "db-postgres")]
    impl Write for CapturedOutput {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn top_domain_count_decoding_preserves_scope_diagnostics() {
        assert_eq!(decode_top_domain_count(Ok(4), false).unwrap(), 4);
        assert_eq!(decode_top_domain_count(Ok(7), true).unwrap(), 7);

        let global_error =
            decode_top_domain_count(Err(sqlx::Error::ColumnNotFound("scan_count".into())), false)
                .expect_err("malformed global count should fail decoding");
        assert!(
            global_error
                .to_string()
                .contains("Invalid top domain field scan_count")
        );

        let owner_error =
            decode_top_domain_count(Err(sqlx::Error::ColumnNotFound("scan_count".into())), true)
                .expect_err("malformed owner count should fail decoding");
        assert!(
            owner_error
                .to_string()
                .contains("Invalid owned top domain count")
        );
    }

    #[test]
    fn elapsed_database_duration_saturates_at_u64_max() {
        assert_eq!(elapsed_millis_to_u64(42), 42);
        assert_eq!(elapsed_millis_to_u64(u128::MAX), u64::MAX);
    }

    #[test]
    fn test_query_builder_placeholders_postgres() {
        let mut builder = QueryBuilder::new(DatabaseType::Postgres);
        assert_eq!(builder.placeholder(), "$1");
        assert_eq!(builder.placeholder(), "$2");
        assert_eq!(builder.placeholders(2), "$3, $4");
        builder.reset();
        assert_eq!(builder.placeholder(), "$1");
    }

    #[test]
    fn test_query_builder_placeholders_sqlite() {
        let mut builder = QueryBuilder::new(DatabaseType::Sqlite);
        assert_eq!(builder.placeholder(), "?");
        assert_eq!(builder.placeholder(), "?");
        assert_eq!(builder.placeholders(2), "?, ?");
        builder.reset();
        assert_eq!(builder.placeholder(), "?");
    }

    #[test]
    fn test_insert_returning_query_sqlite() {
        let mut builder = QueryBuilder::new(DatabaseType::Sqlite);
        let query = builder.insert_returning_query("items", &["a", "b"], "id");
        assert_eq!(query, "INSERT INTO items (a, b) VALUES (?, ?)");
    }

    #[test]
    fn test_batch_insert_query_postgres() {
        let mut builder = QueryBuilder::new(DatabaseType::Postgres);
        let query = builder.batch_insert_query("items", &["a", "b"], 2);
        assert_eq!(query, "INSERT INTO items (a, b) VALUES ($1, $2), ($3, $4)");
    }

    #[test]
    fn test_insert_query_postgres_and_sqlite() {
        let mut pg = QueryBuilder::new(DatabaseType::Postgres);
        let pg_query = pg.insert_query("items", &["a", "b"]);
        assert_eq!(pg_query, "INSERT INTO items (a, b) VALUES ($1, $2)");
        assert_eq!(
            pg.insert_returning_query("items", &["a", "b"], "id"),
            "INSERT INTO items (a, b) VALUES ($1, $2) RETURNING id"
        );
        assert_eq!(
            pg.insert_on_conflict_do_nothing_query("items", &["a"], "a", "id"),
            "INSERT INTO items (a) VALUES ($1) ON CONFLICT (a) DO NOTHING RETURNING id"
        );

        let mut sqlite = QueryBuilder::new(DatabaseType::Sqlite);
        let sqlite_query = sqlite.insert_query("items", &["a", "b"]);
        assert_eq!(sqlite_query, "INSERT INTO items (a, b) VALUES (?, ?)");
    }

    #[test]
    fn test_select_where_query_resets_counter() {
        let mut builder = QueryBuilder::new(DatabaseType::Postgres);
        let query = builder.select_where_query("items", "a, b", "id");
        assert_eq!(query, "SELECT a, b FROM items WHERE id = $1");
        let query2 = builder.select_where_query("items", "a", "id");
        assert_eq!(query2, "SELECT a FROM items WHERE id = $1");
    }

    #[test]
    fn test_sanitize_identifier_valid() {
        assert!(!sanitize_identifier("table_name").is_empty());
        assert!(!sanitize_identifier("column123").is_empty());
        assert!(!sanitize_identifier("a_b_c").is_empty());
    }

    #[test]
    #[should_panic(expected = "must be 1-128 chars")]
    fn test_sanitize_identifier_empty() {
        sanitize_identifier("");
    }

    #[test]
    #[should_panic(expected = "only alphanumeric and underscore allowed")]
    fn test_sanitize_identifier_invalid_chars() {
        sanitize_identifier("table-name");
    }

    #[test]
    #[should_panic(expected = "only alphanumeric and underscore allowed")]
    fn test_sanitize_identifier_injection() {
        sanitize_identifier("table;drop");
    }

    #[test]
    #[should_panic(expected = "must be 1-128 chars")]
    fn test_sanitize_identifier_too_long() {
        sanitize_identifier(&"a".repeat(200));
    }

    #[test]
    #[cfg(feature = "db-postgres")]
    fn postgres_connect_options_reject_malformed_connection_strings() {
        let error = postgres_connect_options("not a PostgreSQL connection string")
            .expect_err("malformed PostgreSQL connection string should be rejected");

        assert!(
            error
                .to_string()
                .contains("PostgreSQL connection options are invalid")
        );
    }

    #[tokio::test]
    #[cfg(feature = "db-sqlite")]
    async fn test_sqlite_pool_creation() {
        let config = DatabaseConfig::sqlite(PathBuf::from(":memory:"));
        let pool = DatabasePool::new(&config)
            .await
            .expect("test assertion should succeed");

        assert_eq!(pool.db_type(), DatabaseType::Sqlite);
        pool.close().await;
    }

    #[tokio::test]
    #[cfg(feature = "db-sqlite")]
    async fn sqlite_statement_failures_are_reported_by_database_operations() {
        let pool = DatabasePool::new(&DatabaseConfig::sqlite(PathBuf::from(":memory:")))
            .await
            .expect("in-memory SQLite should connect");

        let insert_error = pool
            .execute_insert_returning(
                "INSERT INTO missing_table (name) VALUES (?)",
                vec![BindValue::String("value".to_string())],
            )
            .await
            .expect_err("insert into a missing table should fail");
        assert!(insert_error.to_string().contains("Insert query failed"));

        let conflict_error = pool
            .execute_insert_on_conflict_returning(
                "INSERT INTO missing_table (name) VALUES (?) ON CONFLICT (name) DO NOTHING",
                vec![BindValue::String("value".to_string())],
            )
            .await
            .expect_err("conflict insert into a missing table should fail");
        assert!(conflict_error.to_string().contains("Insert query failed"));

        let execute_error = pool
            .execute("SELECT * FROM missing_table", Vec::new())
            .await
            .expect_err("executing a query against a missing table should fail");
        assert!(execute_error.to_string().contains("Query failed"));

        let fetch_error = pool
            .fetch_optional_id("SELECT id FROM missing_table", Vec::new())
            .await
            .expect_err("fetching an ID from a missing table should fail");
        assert!(fetch_error.to_string().contains("Query failed"));

        let global_domains_error = pool
            .get_top_domains(10)
            .await
            .expect_err("top-domain queries against a missing table should fail");
        assert!(
            global_domains_error
                .to_string()
                .contains("Failed to query top domains")
        );

        let owned_domains_error = pool
            .get_top_domains_for_owner(10, "principal", None)
            .await
            .expect_err("owner-scoped top-domain queries against a missing table should fail");
        assert!(
            owned_domains_error
                .to_string()
                .contains("Failed to query owned top domains")
        );

        pool.close().await;
    }

    #[tokio::test]
    #[cfg(feature = "db-postgres")]
    async fn postgres_top_domain_queries_report_invalid_domain_types() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let admin = PgPoolOptions::new()
            .connect(&url)
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!("cipherrun_top_domains_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .expect("isolated schema should be created");
        let options = PgConnectOptions::from_str(&url)
            .expect("test PostgreSQL URL should be valid")
            .options([("search_path", schema.as_str())]);
        let pool = PgPoolOptions::new()
            .connect_with(options)
            .await
            .expect("isolated schema should accept connections");
        sqlx::query(
            "CREATE TABLE scans (target_hostname BYTEA, scan_timestamp TIMESTAMPTZ, principal_id TEXT, tenant_id TEXT)",
        )
        .execute(&pool)
        .await
        .expect("malformed fixture schema should be created");
        sqlx::query("INSERT INTO scans VALUES (decode('6869', 'hex'), NOW(), 'principal', NULL)")
            .execute(&pool)
            .await
            .expect("malformed fixture row should be inserted");
        let database = DatabasePool::Postgres(pool.clone());

        let global_error = database
            .get_top_domains(10)
            .await
            .expect_err("binary domain names should fail text decoding");
        assert!(
            global_error
                .to_string()
                .contains("Invalid top domain field target_hostname")
        );
        let owner_error = database
            .get_top_domains_for_owner(10, "principal", None)
            .await
            .expect_err("owner-scoped binary names should fail text decoding");
        assert!(
            owner_error
                .to_string()
                .contains("Invalid owned top domain name")
        );

        pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await
            .expect("isolated schema should be removed");
        admin.close().await;
    }

    #[tokio::test]
    #[cfg(feature = "db-sqlite")]
    async fn sqlite_operations_cover_query_and_binding_paths() {
        let config = DatabaseConfig::sqlite(PathBuf::from(":memory:"));
        let pool = DatabasePool::new(&config).await.unwrap();
        pool.execute(
            "CREATE TABLE items (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE)",
            Vec::new(),
        )
        .await
        .unwrap();

        let id = pool
            .execute_insert_returning(
                "INSERT INTO items (name) VALUES (?)",
                vec![BindValue::String("first".to_string())],
            )
            .await
            .unwrap();
        assert_eq!(id, 1);
        assert_eq!(
            pool.execute_insert_on_conflict_returning(
                "INSERT OR IGNORE INTO items (name) VALUES (?)",
                vec![BindValue::String("second".to_string())],
            )
            .await
            .unwrap(),
            Some(2)
        );
        assert_eq!(
            pool.execute_insert_on_conflict_returning(
                "INSERT OR IGNORE INTO items (name) VALUES (?)",
                vec![BindValue::String("second".to_string())],
            )
            .await
            .unwrap(),
            None
        );
        assert_eq!(
            pool.fetch_optional_id(
                "SELECT id FROM items WHERE name = ?",
                vec![BindValue::String("first".to_string())],
            )
            .await
            .unwrap(),
            Some(1)
        );
        assert_eq!(
            pool.fetch_optional_id(
                "SELECT id FROM items WHERE name = ?",
                vec![BindValue::String("missing".to_string())],
            )
            .await
            .unwrap(),
            None
        );

        let now = chrono::Utc::now();
        pool.execute(
            "SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?",
            vec![
                BindValue::Int64(1),
                BindValue::Int32(2),
                BindValue::Int16(3),
                BindValue::String("value".to_string()),
                BindValue::Bool(true),
                BindValue::OptInt32(Some(4)),
                BindValue::OptInt32(None),
                BindValue::OptString(Some("optional".to_string())),
                BindValue::OptString(None),
                BindValue::OptBytes(Some(vec![5, 6])),
                BindValue::OptBytes(None),
                BindValue::DateTime(now),
            ],
        )
        .await
        .unwrap();
        pool.close().await;
    }

    /// Equal scan counts rank by most recent scan, then hostname.
    async fn assert_top_domain_ties_are_deterministic(pool: &DatabasePool) {
        pool.execute(
            "CREATE TABLE scans (target_hostname TEXT, scan_timestamp TIMESTAMPTZ, principal_id TEXT, tenant_id TEXT)",
            Vec::new(),
        )
        .await
        .unwrap();
        let now = chrono::Utc::now();
        for (hostname, age_minutes) in [
            ("alpha.example", 30),
            ("beta.example", 10),
            ("gamma.example", 10),
            ("zeta.example", 1),
        ] {
            pool.execute(
                "INSERT INTO scans VALUES ($1, $2, 'principal', NULL)",
                vec![
                    BindValue::String(hostname.to_string()),
                    BindValue::DateTime(now - chrono::Duration::minutes(age_minutes)),
                ],
            )
            .await
            .unwrap();
        }
        let names = |rows: Vec<(String, i64, chrono::DateTime<chrono::Utc>)>| {
            rows.into_iter().map(|row| row.0).collect::<Vec<_>>()
        };
        let expected = ["zeta.example", "beta.example", "gamma.example"];
        assert_eq!(names(pool.get_top_domains(3).await.unwrap()), expected);
        assert_eq!(
            names(
                pool.get_top_domains_for_owner(3, "principal", None)
                    .await
                    .unwrap()
            ),
            expected
        );
    }

    #[tokio::test]
    #[cfg(feature = "db-sqlite")]
    async fn sqlite_top_domain_ties_rank_by_recency_then_name() {
        let pool = DatabasePool::new(&DatabaseConfig::sqlite(PathBuf::from(":memory:")))
            .await
            .unwrap();
        assert_top_domain_ties_are_deterministic(&pool).await;
        pool.close().await;
    }

    #[tokio::test]
    async fn postgres_top_domain_ties_rank_by_recency_then_name() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let admin = PgPoolOptions::new()
            .connect(&url)
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!("cipherrun_top_ties_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .expect("isolated schema should be created");
        let options = PgConnectOptions::from_str(&url)
            .expect("test PostgreSQL URL should be valid")
            .options([("search_path", schema.as_str())]);
        let pool = PgPoolOptions::new()
            .connect_with(options)
            .await
            .expect("isolated schema should accept connections");
        let database = DatabasePool::Postgres(pool.clone());
        assert_top_domain_ties_are_deterministic(&database).await;
        pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await
            .expect("isolated schema should be removed");
        admin.close().await;
    }

    #[tokio::test]
    #[cfg(feature = "db-sqlite")]
    async fn sqlite_top_domain_queries_return_global_and_owner_scoped_rows() {
        let config = DatabaseConfig::sqlite(PathBuf::from(":memory:"));
        let pool = DatabasePool::new(&config).await.unwrap();
        pool.execute(
            "CREATE TABLE scans (target_hostname TEXT, scan_timestamp TIMESTAMP, principal_id TEXT, tenant_id TEXT)",
            Vec::new(),
        )
        .await
        .unwrap();
        let latest = chrono::Utc::now();
        for (hostname, principal, tenant, timestamp) in [
            (
                "owned.example",
                "principal-1",
                Some("tenant-1"),
                latest - chrono::Duration::minutes(2),
            ),
            ("owned.example", "principal-1", Some("tenant-1"), latest),
            ("public.example", "principal-2", None, latest),
        ] {
            pool.execute(
                "INSERT INTO scans (target_hostname, scan_timestamp, principal_id, tenant_id) VALUES (?, ?, ?, ?)",
                vec![
                    BindValue::String(hostname.to_string()),
                    BindValue::DateTime(timestamp),
                    BindValue::String(principal.to_string()),
                    BindValue::OptString(tenant.map(str::to_string)),
                ],
            )
            .await
            .unwrap();
        }

        // Bound timestamps are stored as RFC 3339 text ("...T...+00:00");
        // a scan just outside the 30-day window must not survive a textual
        // comparison against SQLite's "YYYY-MM-DD HH:MM:SS" format.
        pool.execute(
            "INSERT INTO scans (target_hostname, scan_timestamp, principal_id, tenant_id) VALUES (?, ?, ?, ?)",
            vec![
                BindValue::String("stale.example".to_string()),
                BindValue::DateTime(latest - chrono::Duration::days(30) - chrono::Duration::minutes(1)),
                BindValue::String("principal-1".to_string()),
                BindValue::OptString(Some("tenant-1".to_string())),
            ],
        )
        .await
        .unwrap();

        let global = pool.get_top_domains(10).await.unwrap();
        assert_eq!(global.len(), 2, "{global:?}");
        assert_eq!(global[0].0, "owned.example");
        assert_eq!(global[0].1, 2);
        assert_eq!(global[0].2.timestamp(), latest.timestamp());
        let owned = pool
            .get_top_domains_for_owner(10, "principal-1", Some("tenant-1"))
            .await
            .unwrap();
        assert_eq!(owned.len(), 1, "{owned:?}");
        assert_eq!(owned[0].0, "owned.example");
        assert_eq!(owned[0].1, 2);
        let tenantless = pool
            .get_top_domains_for_owner(10, "principal-2", None)
            .await
            .unwrap();
        assert_eq!(tenantless.len(), 1);
        assert_eq!(tenantless[0].0, "public.example");
        pool.close().await;
    }

    #[tokio::test]
    #[cfg(feature = "db-sqlite")]
    async fn sqlite_top_domain_queries_reject_unreadable_aggregate_fields() {
        let pool = DatabasePool::new(&DatabaseConfig::sqlite(PathBuf::from(":memory:")))
            .await
            .unwrap();
        pool.execute(
            "CREATE TABLE scans (target_hostname, scan_timestamp, principal_id, tenant_id)",
            Vec::new(),
        )
        .await
        .unwrap();
        pool.execute(
            "INSERT INTO scans VALUES (X'FF', datetime('now'), 'principal', 'tenant')",
            Vec::new(),
        )
        .await
        .unwrap();

        let global_domain_error = pool
            .get_top_domains(10)
            .await
            .expect_err("a non-UTF8 domain value must be rejected");
        assert!(
            global_domain_error
                .to_string()
                .contains("Invalid top domain field target_hostname")
        );
        let owned_domain_error = pool
            .get_top_domains_for_owner(10, "principal", Some("tenant"))
            .await
            .expect_err("a non-UTF8 owned domain value must be rejected");
        assert!(
            owned_domain_error
                .to_string()
                .contains("Invalid owned top domain name")
        );

        pool.execute("DELETE FROM scans", Vec::new()).await.unwrap();
        pool.execute(
            // SQLite's datetime() accepts 'now' (the row is inside the window),
            // but it is not a timestamp the row decoder can read.
            "INSERT INTO scans VALUES ('valid.example', 'now', 'principal', 'tenant')",
            Vec::new(),
        )
        .await
        .unwrap();

        let global_timestamp_error = pool
            .get_top_domains(10)
            .await
            .expect_err("an invalid aggregate timestamp must be rejected");
        assert!(
            global_timestamp_error
                .to_string()
                .contains("Invalid top domain field last_scan")
        );
        let owned_timestamp_error = pool
            .get_top_domains_for_owner(10, "principal", Some("tenant"))
            .await
            .expect_err("an invalid owned aggregate timestamp must be rejected");
        assert!(
            owned_timestamp_error
                .to_string()
                .contains("Invalid owned top domain timestamp")
        );

        // datetime() returns NULL for text it cannot parse. Such a row must
        // still reach the decoder (and fail) instead of being dropped by the
        // 30-day filter, even when the same host also has valid scans.
        pool.execute("DELETE FROM scans", Vec::new()).await.unwrap();
        pool.execute(
            "INSERT INTO scans VALUES ('valid.example', datetime('now'), 'principal', 'tenant'), ('valid.example', 'not-a-timestamp', 'principal', 'tenant')",
            Vec::new(),
        )
        .await
        .unwrap();
        let global_unparseable = pool
            .get_top_domains(10)
            .await
            .expect_err("an unparseable stored timestamp must be rejected");
        assert!(
            global_unparseable
                .to_string()
                .contains("Invalid top domain field last_scan")
        );
        let owned_unparseable = pool
            .get_top_domains_for_owner(10, "principal", Some("tenant"))
            .await
            .expect_err("an unparseable owned timestamp must be rejected");
        assert!(
            owned_unparseable
                .to_string()
                .contains("Invalid owned top domain timestamp")
        );
        pool.close().await;
    }

    #[tokio::test]
    #[cfg(feature = "db-sqlite")]
    async fn sqlite_pool_reports_failure_when_the_database_path_is_a_directory() {
        let directory = tempfile::tempdir().expect("SQLite test directory should be created");
        let config = DatabaseConfig::sqlite(directory.path().to_path_buf());

        let error = match DatabasePool::new(&config).await {
            Ok(pool) => {
                pool.close().await;
                panic!("a directory cannot be opened as a SQLite database file");
            }
            Err(error) => error,
        };

        assert!(matches!(error, crate::TlsError::DatabaseError(_)));
        assert!(error.to_string().contains("SQLite connection failed"));
    }

    #[tokio::test]
    #[cfg(feature = "db-sqlite")]
    async fn sqlite_pool_reports_malformed_connection_uri() {
        let config = DatabaseConfig::sqlite(PathBuf::from("invalid?mode=unknown"));

        let error = match DatabasePool::new(&config).await {
            Ok(pool) => {
                pool.close().await;
                panic!("an unknown SQLite mode must fail connection-string parsing");
            }
            Err(error) => error,
        };

        assert!(matches!(error, crate::TlsError::DatabaseError(_)));
        assert!(
            error
                .to_string()
                .contains("Failed to parse SQLite connection string")
        );
    }

    #[tokio::test]
    #[cfg(feature = "db-postgres")]
    async fn postgres_pool_rejects_zero_connections_before_connecting() {
        let mut config = DatabaseConfig::postgres(
            "localhost".to_string(),
            5432,
            "cipherrun".to_string(),
            "cipherrun".to_string(),
            "test-only-password".to_string(),
        );
        config.max_connections = Some(0);

        let error = match DatabasePool::new(&config).await {
            Ok(pool) => {
                pool.close().await;
                panic!("zero PostgreSQL connections must be rejected");
            }
            Err(error) => error,
        };

        assert!(matches!(error, crate::TlsError::DatabaseError(_)));
        assert!(
            error
                .to_string()
                .contains("max_connections must be greater than 0")
        );
    }

    #[tokio::test]
    #[cfg(feature = "db-postgres")]
    async fn postgres_pool_reports_connection_failure_without_leaking_credentials() {
        use std::time::Duration;

        let config = DatabaseConfig::postgres(
            "127.0.0.1".to_string(),
            1,
            "unavailable".to_string(),
            "test-user".to_string(),
            "test-only-password".to_string(),
        );

        let error = match DatabasePool::connect_postgres(&config, Duration::from_millis(100)).await
        {
            Ok(pool) => {
                pool.close().await;
                panic!("an unavailable PostgreSQL port must fail pool creation");
            }
            Err(error) => error,
        };

        assert!(matches!(error, crate::TlsError::DatabaseError(_)));
        let message = error.to_string();
        assert!(message.contains("PostgreSQL connection failed"));
        assert!(!message.contains("test-only-password"));
    }

    #[tokio::test]
    #[cfg(feature = "db-postgres")]
    async fn postgres_pool_creation_uses_the_configured_backend_when_available() {
        use tracing::instrument::WithSubscriber;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let url = url::Url::parse(&url).expect("test PostgreSQL URL should be valid");
        let config = DatabaseConfig::postgres(
            url.host_str()
                .expect("test PostgreSQL URL should include a host")
                .to_string(),
            url.port().unwrap_or(5432),
            url.path().trim_start_matches('/').to_string(),
            url.username().to_string(),
            url.password().unwrap_or_default().to_string(),
        );

        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(output.clone())
            .finish();
        let pool = DatabasePool::new(&config)
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .expect("configured PostgreSQL should initialize a pool");

        assert_eq!(pool.db_type(), DatabaseType::Postgres);
        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let event = events
            .iter()
            .find(|event| event["fields"]["event_name"] == "database.pool.connected")
            .expect("successful pool creation should emit a structured event");
        assert_eq!(event["fields"]["event_name"], "database.pool.connected");
        assert_eq!(event["fields"]["database_backend"], "postgres");
        assert_eq!(event["fields"]["outcome"], "connected");
        assert!(event["fields"]["duration_ms"].is_number());
        assert!(!output.contains("cipherrun-ci-only"));
        pool.health_check()
            .await
            .expect("configured PostgreSQL pool should pass its health check");
        pool.close().await;
    }

    #[tokio::test]
    #[cfg(feature = "db-postgres")]
    async fn postgres_operations_report_unavailable_backend_errors() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::time::Duration;

        let pg_pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_millis(100))
            .connect_lazy_with(
                PgConnectOptions::new()
                    .host("127.0.0.1")
                    .port(1)
                    .username("unavailable")
                    .password("unavailable")
                    .database("unavailable"),
            );
        let pool = DatabasePool::Postgres(pg_pool);

        assert!(pool.health_check().await.is_err());
        assert!(pool.get_top_domains(10).await.is_err());
        assert!(
            pool.get_top_domains_for_owner(10, "principal", Some("tenant"))
                .await
                .is_err()
        );
        assert!(
            pool.execute_insert_returning(
                "INSERT INTO items (name) VALUES ($1) RETURNING id",
                vec![BindValue::String("value".to_string())],
            )
            .await
            .is_err()
        );
        assert!(
            pool.execute_insert_on_conflict_returning(
                "INSERT INTO items (name) VALUES ($1) ON CONFLICT (name) DO NOTHING RETURNING id",
                vec![BindValue::String("value".to_string())],
            )
            .await
            .is_err()
        );
        assert!(
            pool.execute(
                "SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12",
                vec![
                    BindValue::Int64(1),
                    BindValue::Int32(2),
                    BindValue::Int16(3),
                    BindValue::String("value".to_string()),
                    BindValue::Bool(true),
                    BindValue::OptInt32(Some(4)),
                    BindValue::OptInt32(None),
                    BindValue::OptString(Some("optional".to_string())),
                    BindValue::OptString(None),
                    BindValue::OptBytes(Some(vec![5, 6])),
                    BindValue::OptBytes(None),
                    BindValue::DateTime(chrono::Utc::now()),
                ],
            )
            .await
            .is_err()
        );
        assert!(
            pool.fetch_optional_id("SELECT $1", vec![BindValue::Int64(1)])
                .await
                .is_err()
        );
        pool.close().await;
    }

    #[tokio::test]
    #[cfg(feature = "db-postgres")]
    async fn postgres_operations_cover_queries_and_typed_bindings() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let admin = PgPoolOptions::new()
            .connect_with(PgConnectOptions::from_str(&url).expect("test URL should be valid"))
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!("cipherrun_test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .expect("test schema should be created");
        let options = PgConnectOptions::from_str(&url)
            .expect("test URL should be valid")
            .options([("search_path", schema.as_str())]);
        let pool = PgPoolOptions::new()
            .connect_with(options)
            .await
            .expect("test schema should accept connections");
        let database = DatabasePool::Postgres(pool.clone());
        sqlx::query("CREATE TABLE items (id BIGSERIAL PRIMARY KEY, name TEXT UNIQUE)")
            .execute(&pool)
            .await
            .expect("test items table should be created");
        sqlx::query(
            "CREATE TABLE scans (target_hostname TEXT, scan_timestamp TIMESTAMPTZ, principal_id TEXT, tenant_id TEXT)",
        )
        .execute(&pool)
        .await
        .expect("test scans table should be created");

        assert_eq!(database.db_type(), DatabaseType::Postgres);
        database
            .health_check()
            .await
            .expect("health check should pass");
        let first_id = database
            .execute_insert_returning(
                "INSERT INTO items (name) VALUES ($1) RETURNING id",
                vec![BindValue::String("first".to_string())],
            )
            .await
            .expect("returning insert should succeed");
        assert_eq!(first_id, 1);
        assert_eq!(
            database
                .execute_insert_on_conflict_returning(
                    "INSERT INTO items (name) VALUES ($1) ON CONFLICT (name) DO NOTHING RETURNING id",
                    vec![BindValue::String("second".to_string())],
                )
                .await
                .expect("new conflict-safe insert should succeed"),
            Some(2)
        );
        assert_eq!(
            database
                .execute_insert_on_conflict_returning(
                    "INSERT INTO items (name) VALUES ($1) ON CONFLICT (name) DO NOTHING RETURNING id",
                    vec![BindValue::String("second".to_string())],
                )
                .await
                .expect("duplicate conflict-safe insert should succeed"),
            None
        );
        assert_eq!(
            database
                .fetch_optional_id(
                    "SELECT id FROM items WHERE name = $1",
                    vec![BindValue::String("first".to_string())],
                )
                .await
                .expect("existing ID query should succeed"),
            Some(1)
        );
        assert_eq!(
            database
                .fetch_optional_id(
                    "SELECT id FROM items WHERE name = $1",
                    vec![BindValue::String("missing".to_string())],
                )
                .await
                .expect("missing ID query should succeed"),
            None
        );

        let now = chrono::Utc::now();
        for (hostname, principal, tenant) in [
            ("owned.example", "alice", Some("tenant-a")),
            ("owned.example", "alice", Some("tenant-a")),
            ("public.example", "bob", None),
        ] {
            sqlx::query(
                "INSERT INTO scans (target_hostname, scan_timestamp, principal_id, tenant_id) VALUES ($1, $2, $3, $4)",
            )
            .bind(hostname)
            .bind(now)
            .bind(principal)
            .bind(tenant)
            .execute(&pool)
            .await
            .expect("scan row should insert");
        }
        let global = database
            .get_top_domains(10)
            .await
            .expect("global top domains query should succeed");
        assert_eq!(global.len(), 2);
        assert_eq!((global[0].0.as_str(), global[0].1), ("owned.example", 2));
        let owned = database
            .get_top_domains_for_owner(10, "alice", Some("tenant-a"))
            .await
            .expect("owned top domains query should succeed");
        assert_eq!(owned.len(), 1);
        assert_eq!((owned[0].0.as_str(), owned[0].1), ("owned.example", 2));
        let tenantless = database
            .get_top_domains_for_owner(10, "bob", None)
            .await
            .expect("tenantless owner query should succeed");
        assert_eq!(tenantless[0].0, "public.example");

        sqlx::query("DROP TABLE scans")
            .execute(&pool)
            .await
            .expect("test scans table should be replaced");
        sqlx::query(
            "CREATE TABLE scans (target_hostname INTEGER, scan_timestamp TIMESTAMPTZ, principal_id TEXT, tenant_id TEXT)",
        )
        .execute(&pool)
        .await
        .expect("malformed test scans table should be created");
        sqlx::query(
            "INSERT INTO scans (target_hostname, scan_timestamp, principal_id, tenant_id) VALUES (42, $1, 'alice', 'tenant-a')",
        )
        .bind(now)
        .execute(&pool)
        .await
        .expect("malformed aggregate row should insert");
        let global_error = database
            .get_top_domains(10)
            .await
            .expect_err("non-text domain value should fail decoding");
        assert!(
            global_error
                .to_string()
                .contains("Invalid top domain field target_hostname")
        );
        let owned_error = database
            .get_top_domains_for_owner(10, "alice", Some("tenant-a"))
            .await
            .expect_err("non-text owned domain value should fail decoding");
        assert!(
            owned_error
                .to_string()
                .contains("Invalid owned top domain name")
        );

        sqlx::query("DROP TABLE scans")
            .execute(&pool)
            .await
            .expect("test scans table should be replaced for timestamp validation");
        sqlx::query(
            "CREATE TABLE scans (target_hostname TEXT, scan_timestamp TIMESTAMPTZ, principal_id TEXT, tenant_id TEXT)",
        )
        .execute(&pool)
        .await
        .expect("timestamp validation scans table should be created");
        sqlx::query(
            "INSERT INTO scans (target_hostname, scan_timestamp, principal_id, tenant_id) VALUES ('infinite-time.example', 'infinity', 'alice', 'tenant-a')",
        )
        .execute(&pool)
        .await
        .expect("infinite PostgreSQL timestamps should insert");
        let global_timestamp_error = database
            .get_top_domains(10)
            .await
            .expect_err("infinite aggregate timestamps must not decode as concrete timestamps");
        assert!(
            global_timestamp_error
                .to_string()
                .contains("Invalid top domain field last_scan")
        );
        let owned_timestamp_error = database
            .get_top_domains_for_owner(10, "alice", Some("tenant-a"))
            .await
            .expect_err(
                "infinite owned aggregate timestamps must not decode as concrete timestamps",
            );
        assert!(
            owned_timestamp_error
                .to_string()
                .contains("Invalid owned top domain timestamp")
        );

        database
            .execute(
                "SELECT $1::BIGINT, $2::INTEGER, $3::SMALLINT, $4::TEXT, $5::BOOLEAN, $6::INTEGER, $7::INTEGER, $8::TEXT, $9::TEXT, $10::BYTEA, $11::BYTEA, $12::TIMESTAMPTZ",
                vec![
                    BindValue::Int64(1),
                    BindValue::Int32(2),
                    BindValue::Int16(3),
                    BindValue::String("value".to_string()),
                    BindValue::Bool(true),
                    BindValue::OptInt32(Some(4)),
                    BindValue::OptInt32(None),
                    BindValue::OptString(Some("optional".to_string())),
                    BindValue::OptString(None),
                    BindValue::OptBytes(Some(vec![5, 6])),
                    BindValue::OptBytes(None),
                    BindValue::DateTime(now),
                ],
            )
            .await
            .expect("all PostgreSQL bind values should be supported");

        database.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await
            .expect("test schema should be removed");
        admin.close().await;
    }

    #[tokio::test]
    #[cfg(feature = "db-postgres")]
    async fn test_postgres_pool_rejects_zero_max_connections_before_connecting() {
        let mut config = DatabaseConfig::postgres(
            "127.0.0.1".to_string(),
            5432,
            "cipherrun".to_string(),
            "user".to_string(),
            "pass".to_string(),
        );
        config.max_connections = Some(0);

        let err = match DatabasePool::new(&config).await {
            Ok(_) => panic!("zero max_connections should fail before connection"),
            Err(err) => err,
        };

        assert!(err.to_string().contains("max_connections"));
    }
}
