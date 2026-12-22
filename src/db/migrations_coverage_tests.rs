use super::migration_entry_path;
#[cfg(feature = "db-postgres")]
use super::revert_migration_from;
#[cfg(feature = "db-postgres")]
use crate::db::DatabasePool;
#[cfg(feature = "db-postgres")]
use std::path::Path;

#[test]
fn failed_migration_directory_entries_keep_database_context() {
    let error = migration_entry_path(Err(std::io::Error::other("entry read failed")))
        .expect_err("failed directory entries should be returned as database errors");

    assert!(error.to_string().contains("Failed to read migration entry"));
    assert!(error.to_string().contains("entry read failed"));
}

#[cfg(feature = "db-postgres")]
#[tokio::test]
async fn postgres_revert_reports_migrator_creation_failure() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://test:test@127.0.0.1/test")
        .expect("lazy PostgreSQL pool should accept a valid URL");
    let database = DatabasePool::Postgres(pool);
    let missing_migrations = tempfile::tempdir().expect("temporary path should be created");

    let missing_path = missing_migrations.path().join("not-a-migrations-directory");
    let error = revert_migration_from(&database, &missing_path)
        .await
        .expect_err("an empty migration directory should fail migrator initialization");

    assert!(error.to_string().contains("Failed to create migrator"));
}

#[cfg(feature = "db-postgres")]
#[tokio::test]
async fn postgres_revert_reports_database_execution_failure() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://test:test@127.0.0.1/test")
        .expect("lazy PostgreSQL pool should accept a valid URL");
    pool.close().await;
    let database = DatabasePool::Postgres(pool);

    let error = revert_migration_from(&database, Path::new("migrations/postgres"))
        .await
        .expect_err("closed PostgreSQL pools should report migration rollback failures");

    assert!(
        error
            .to_string()
            .contains("PostgreSQL migration revert failed")
    );
}
