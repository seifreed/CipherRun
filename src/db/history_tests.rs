use super::*;

async fn test_database() -> (CipherRunDatabase, tempfile::TempDir) {
    let directory = tempfile::tempdir().expect("temporary database directory should exist");
    let config = crate::db::DatabaseConfig::sqlite(directory.path().join("history.db"));
    let database = CipherRunDatabase::new(&config)
        .await
        .expect("test database should initialize");
    (database, directory)
}

#[test]
fn cleanup_cutoff_rejects_invalid_days() {
    assert!(cleanup_cutoff_days_ago(-1).is_err());
    assert!(cleanup_cutoff_days_ago(i64::MAX).is_err());
    assert!(cleanup_cutoff_days_ago(100_000_000_000).is_err());
}

#[tokio::test]
async fn history_rejects_nonpositive_limits() {
    let (database, _directory) = test_database().await;

    assert!(
        database
            .get_scan_history("example.com", 443, 0)
            .await
            .is_err()
    );
    database.close().await;
}

#[tokio::test]
async fn history_orders_equal_timestamps_by_scan_id_and_returns_latest() {
    let (database, _directory) = test_database().await;
    let timestamp = Utc::now();
    let mut first = ScanRecord::new("example.com".to_string(), 443);
    first.scan_timestamp = timestamp;
    let mut second = ScanRecord::new("example.com".to_string(), 443);
    second.scan_timestamp = timestamp;
    let first_id = database
        .scan_repo
        .create_scan(&first)
        .await
        .expect("first scan should persist");
    let second_id = database
        .scan_repo
        .create_scan(&second)
        .await
        .expect("second scan should persist");

    let scans = database
        .get_scan_history_since("example.com", 443, timestamp)
        .await
        .expect("history should load");
    assert_eq!(
        scans.iter().map(|scan| scan.scan_id).collect::<Vec<_>>(),
        [Some(first_id), Some(second_id)]
    );
    assert_eq!(
        database
            .get_latest_scan("example.com", 443)
            .await
            .expect("latest scan should load")
            .and_then(|scan| scan.scan_id),
        Some(second_id)
    );

    database.close().await;
}

async fn scan_ids(database: &CipherRunDatabase) -> Vec<i64> {
    let mut ids = Vec::new();
    for scan in database
        .get_scan_history("retention.example", 443, 100)
        .await
        .expect("history should load")
    {
        ids.push(scan.scan_id.expect("stored scan has an id"));
    }
    ids.sort_unstable();
    ids
}

async fn insert_old_and_recent(database: &CipherRunDatabase) -> (i64, i64) {
    use crate::db::analytics::test_support::insert_scan;
    let old_timestamp = Utc::now() - Duration::days(40);
    let old = insert_scan(
        database,
        "retention.example",
        443,
        old_timestamp,
        None,
        None,
    )
    .await;
    let recent = insert_scan(database, "retention.example", 443, Utc::now(), None, None).await;
    (old, recent)
}

fn capture_json_logs() -> (
    std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    tracing::dispatcher::DefaultGuard,
) {
    #[derive(Clone)]
    struct Writer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Writer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Writer {
        type Writer = Writer;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    let output = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .json()
        .without_time()
        .with_max_level(tracing::Level::INFO)
        .with_writer(Writer(output.clone()))
        .finish();
    let guard = crate::test_tracing::set_subscriber(subscriber);
    (output, guard)
}

fn logged_events(output: &std::sync::Mutex<Vec<u8>>) -> Vec<serde_json::Value> {
    String::from_utf8(output.lock().unwrap().clone())
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).expect("log event should be JSON"))
        .collect()
}

#[tokio::test]
async fn retention_deletes_only_scans_older_than_max_age_and_logs_the_count() {
    let (database, _directory) = test_database().await;
    let (_old, recent) = insert_old_and_recent(&database).await;
    let (output, guard) = capture_json_logs();

    let deleted = database
        .enforce_retention(Some(&RetentionConfig { max_age_days: 30 }))
        .await
        .expect("retention should apply");
    drop(guard);

    assert_eq!(deleted, 1);
    assert_eq!(scan_ids(&database).await, [recent]);
    let events = logged_events(&output);
    let event = events
        .iter()
        .find(|event| event["fields"]["event_name"] == "database.retention.applied")
        .expect("retention event should be logged");
    assert_eq!(event["level"], "INFO");
    assert_eq!(event["fields"]["max_age_days"], 30);
    assert_eq!(event["fields"]["deleted_count"], 1);
    assert_eq!(event["fields"]["outcome"], "success");
    database.close().await;
}

#[tokio::test]
async fn retention_is_disabled_without_a_policy_or_with_zero_days() {
    let (database, _directory) = test_database().await;
    let (old, recent) = insert_old_and_recent(&database).await;

    assert_eq!(database.enforce_retention(None).await.unwrap(), 0);
    assert_eq!(
        database
            .enforce_retention(Some(&RetentionConfig { max_age_days: 0 }))
            .await
            .unwrap(),
        0
    );
    assert_eq!(scan_ids(&database).await, [old, recent]);
    assert!(
        spawn_retention_task(
            CipherRunDatabase::from_pool(database.pool().clone()),
            Some(RetentionConfig { max_age_days: 0 }),
            RETENTION_SWEEP_INTERVAL,
        )
        .is_none()
    );
    assert!(
        spawn_retention_task(
            CipherRunDatabase::from_pool(database.pool().clone()),
            None,
            RETENTION_SWEEP_INTERVAL,
        )
        .is_none()
    );
    database.close().await;
}

#[tokio::test]
async fn opening_a_config_file_applies_its_retention_policy() {
    let directory = tempfile::tempdir().unwrap();
    let database_path = directory.path().join("retention.db");
    let seeded = CipherRunDatabase::new(&crate::db::DatabaseConfig::sqlite(database_path.clone()))
        .await
        .unwrap();
    let (_old, recent) = insert_old_and_recent(&seeded).await;
    seeded.close().await;
    let config_path = directory.path().join("database.toml");
    let config = crate::db::Config {
        database: crate::db::DatabaseConfig::sqlite(database_path),
        retention: Some(RetentionConfig { max_age_days: 30 }),
    };
    std::fs::write(&config_path, toml::to_string(&config).unwrap()).unwrap();

    let database = CipherRunDatabase::from_config_file(&config_path)
        .await
        .expect("config file should open");

    assert_eq!(scan_ids(&database).await, [recent]);
    database.close().await;
}

#[tokio::test]
async fn retention_task_sweeps_immediately_and_stops_when_dropped() {
    let (database, _directory) = test_database().await;
    let (_old, recent) = insert_old_and_recent(&database).await;

    let task = spawn_retention_task(
        CipherRunDatabase::from_pool(database.pool().clone()),
        Some(RetentionConfig { max_age_days: 30 }),
        RETENTION_SWEEP_INTERVAL,
    )
    .expect("enabled policy should start a task");
    for _ in 0..200 {
        if scan_ids(&database).await == [recent] {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(scan_ids(&database).await, [recent]);

    let handle = task.0.abort_handle();
    drop(task);
    tokio::task::yield_now().await;
    for _ in 0..200 {
        if handle.is_finished() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(handle.is_finished());
    database.close().await;
}

#[tokio::test]
async fn retention_task_logs_failures_without_stopping() {
    let (database, _directory) = test_database().await;
    database.pool().close().await;
    let (output, guard) = capture_json_logs();

    let task = spawn_retention_task(
        CipherRunDatabase::from_pool(database.pool().clone()),
        Some(RetentionConfig { max_age_days: 30 }),
        std::time::Duration::from_millis(5),
    )
    .expect("enabled policy should start a task");
    let mut failures = 0;
    for _ in 0..200 {
        failures = logged_events(&output)
            .iter()
            .filter(|event| event["fields"]["event_name"] == "database.retention.failed")
            .count();
        if failures >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    drop(task);
    drop(guard);

    assert!(failures >= 2, "each failed sweep should be logged");
    let events = logged_events(&output);
    let event = events
        .iter()
        .find(|event| event["fields"]["event_name"] == "database.retention.failed")
        .unwrap();
    assert_eq!(event["level"], "ERROR");
    assert_eq!(event["fields"]["outcome"], "failure");
    assert_eq!(event["fields"]["max_age_days"], 30);
}

#[cfg(feature = "db-postgres")]
#[tokio::test]
async fn postgres_retention_deletes_only_expired_scans() {
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use std::str::FromStr;

    let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
        return;
    };
    let admin = PgPoolOptions::new()
        .connect(&url)
        .await
        .expect("test PostgreSQL should accept connections");
    let schema = format!("cipherrun_retention_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .expect("test schema should be created");
    let options = PgConnectOptions::from_str(&url)
        .expect("test URL should be valid")
        .options([("search_path", schema.as_str())]);
    let pool = crate::db::DatabasePool::Postgres(
        PgPoolOptions::new()
            .connect_with(options)
            .await
            .expect("test schema should accept connections"),
    );
    crate::db::run_migrations(&pool)
        .await
        .expect("migrations should run");
    let database = CipherRunDatabase::from_pool(pool);
    let (_old, recent) = insert_old_and_recent(&database).await;

    let deleted = database
        .enforce_retention(Some(&RetentionConfig { max_age_days: 30 }))
        .await
        .expect("retention should apply");

    assert_eq!(deleted, 1);
    assert_eq!(scan_ids(&database).await, [recent]);
    database.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await
        .expect("test schema should be dropped");
}

/// A scan whose certificate could not be retrieved grades `Unverified`, the
/// longest grade name; PostgreSQL must store it in the scan row and its
/// rating rows (the grade columns were VARCHAR(5), so the insert failed and
/// an API job of such a scan ended failed with a database error).
#[cfg(feature = "db-postgres")]
#[tokio::test]
async fn postgres_stores_the_unverified_grade() {
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use std::str::FromStr;

    let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
        return;
    };
    let admin = PgPoolOptions::new()
        .connect(&url)
        .await
        .expect("test PostgreSQL should accept connections");
    let schema = format!("cipherrun_grade_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .expect("test schema should be created");
    let options = PgConnectOptions::from_str(&url)
        .expect("test URL should be valid")
        .options([("search_path", schema.as_str())]);
    let pool = crate::db::DatabasePool::Postgres(
        PgPoolOptions::new()
            .connect_with(options)
            .await
            .expect("test schema should accept connections"),
    );
    crate::db::run_migrations(&pool)
        .await
        .expect("migrations should run");
    let database = CipherRunDatabase::from_pool(pool);
    let grade = crate::rating::grader::Grade::Unverified.to_string();
    let scan = crate::application::PersistedScan {
        target_hostname: "unverified.example".to_string(),
        target_port: 443,
        principal_id: None,
        tenant_id: None,
        created_by_key_id: None,
        overall_grade: Some(grade.clone()),
        overall_score: Some(0),
        scan_duration_ms: 1,
        revocation: None,
        protocols: Vec::new(),
        ciphers: Vec::new(),
        vulnerabilities: Vec::new(),
        conclusive_vulnerability_checks: Default::default(),
        unprobed_certificate_chains: Vec::new(),
        ratings: vec![crate::application::persistence::PersistedRating {
            category: "overall".to_string(),
            score: 0,
            grade: Some(grade.clone()),
            rationale: None,
            endpoint: None,
        }],
        certificates: Vec::new(),
    };

    let stored = database.store_scan(&scan).await;

    database.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await
        .expect("test schema should be dropped");
    stored.expect("an Unverified grade should be stored");
}
