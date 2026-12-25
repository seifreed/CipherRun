use super::{JobQueue, ScanJob};
use crate::api::models::response::ScanStatus;
use crate::db::DatabasePool;
use crate::{Result, tls_bail};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use sqlx::Row;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Mutex;

const TABLE: &str = "cipherrun_jobs";
/// How long a claim on a running job lasts without a renewal. Executors renew
/// it every 30 s while the scan runs, so a worker that crashed or lost the
/// database gives its job back to the queue within two minutes (a Kubernetes
/// node Lease is likewise renewed every 10 s and its node declared lost after
/// a 40 s grace), not an hour later.
const LEASE_SECONDS: i64 = 120;
/// How often a queue looks for expired leases. Recovery runs with the first
/// queue operation after each interval (executors poll the queue every
/// 500 ms while idle), not on every operation: a running job's 200 ms status
/// poll used to repeat it five times a second.
const RECOVERY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);
/// The claim condition of an executor's writes: the row is not cancelled and
/// still carries the claim token of the copy being written.
const CLAIM_HELD: &str = "status <> 'cancelled' AND lease_owner IS NOT DISTINCT FROM";
/// PostgreSQL advisory lock key serialising the queue table DDL across
/// processes (the ASCII bytes of "CRJOBDDL").
const SCHEMA_LOCK_KEY: i64 = 0x4352_4a4f_4244_444c;

/// SQL-backed queue shared by standalone SQLite and distributed PostgreSQL deployments.
pub struct DatabaseJobQueue {
    pool: Arc<DatabasePool>,
    max_capacity: usize,
    retention: Option<Duration>,
    claim_lock: Mutex<()>,
    schema_ready: tokio::sync::OnceCell<()>,
    last_recovery: std::sync::Mutex<Option<Instant>>,
}

impl DatabaseJobQueue {
    pub fn new(
        pool: Arc<DatabasePool>,
        max_capacity: usize,
        retention: Option<Duration>,
    ) -> Arc<Self> {
        Arc::new(Self {
            pool,
            max_capacity,
            retention,
            claim_lock: Mutex::new(()),
            schema_ready: tokio::sync::OnceCell::new(),
            last_recovery: std::sync::Mutex::new(None),
        })
    }

    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(
            event_name = "database.operation",
            operation = "job_queue.ensure_schema"
        )
    )]
    async fn ensure_schema(&self) -> Result<()> {
        // The DDL runs once per queue: PostgreSQL takes an ACCESS EXCLUSIVE
        // lock for ALTER TABLE even when the column exists, so repeating it
        // on every call made any open reader of the table (a pg_dump, a long
        // query on another node) freeze every queue operation behind it.
        self.schema_ready
            .get_or_try_init(|| self.create_schema())
            .await?;
        if self.recovery_due() {
            self.recover_expired_leases().await?;
        }
        Ok(())
    }

    /// Whether the expired-lease recovery should run now; claims the run.
    fn recovery_due(&self) -> bool {
        let mut last = self
            .last_recovery
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last.is_some_and(|last| last.elapsed() < RECOVERY_INTERVAL) {
            return false;
        }
        *last = Some(Instant::now());
        true
    }

    async fn create_schema(&self) -> Result<()> {
        let sqlite = format!(
            "CREATE TABLE IF NOT EXISTS {TABLE} (\
             id TEXT PRIMARY KEY, status TEXT NOT NULL, queued_at TIMESTAMP NOT NULL,\
             job_json TEXT NOT NULL, principal_id TEXT NOT NULL DEFAULT '',\
             tenant_id TEXT NOT NULL DEFAULT '',\
             idempotency_key TEXT, request_fingerprint TEXT, lease_until TIMESTAMP,\
             attempts INTEGER NOT NULL DEFAULT 0, completed_at TIMESTAMP, retry_at TIMESTAMP, duration_ms INTEGER,\
             lease_owner TEXT)"
        );
        let postgres = format!(
            "CREATE TABLE IF NOT EXISTS {TABLE} (\
             id TEXT PRIMARY KEY, status TEXT NOT NULL, queued_at TIMESTAMPTZ NOT NULL,\
             job_json TEXT NOT NULL, principal_id TEXT NOT NULL DEFAULT '',\
             tenant_id TEXT NOT NULL DEFAULT '',\
             idempotency_key TEXT, request_fingerprint TEXT, lease_until TIMESTAMPTZ,\
             attempts INTEGER NOT NULL DEFAULT 0, completed_at TIMESTAMPTZ, retry_at TIMESTAMPTZ, duration_ms BIGINT,\
             lease_owner TEXT)"
        );
        match self.pool.as_ref() {
            DatabasePool::Sqlite(pool) => {
                // BEGIN IMMEDIATE takes the write lock before the column check,
                // so a second process upgrading the same file waits and then
                // sees the columns instead of adding them again.
                let mut transaction = pool
                    .begin_with(sqlx::SqlStr::from_static("BEGIN IMMEDIATE"))
                    .await
                    .map_err(db_error)?;
                sqlx::query(sqlx::AssertSqlSafe(sqlite))
                    .execute(&mut *transaction)
                    .await
                    .map_err(db_error)?;
                let columns = sqlx::query("PRAGMA table_info(cipherrun_jobs)")
                    .fetch_all(&mut *transaction)
                    .await
                    .map_err(db_error)?;
                let names = columns
                    .iter()
                    .map(|row| row.try_get::<String, _>("name"))
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(db_error)?;
                // Tables created by earlier releases lack the later columns.
                for (column, definition) in [
                    ("tenant_id", "TEXT NOT NULL DEFAULT ''"),
                    ("completed_at", "TIMESTAMP"),
                    ("retry_at", "TIMESTAMP"),
                    ("duration_ms", "INTEGER"),
                    ("lease_owner", "TEXT"),
                ] {
                    if !names.iter().any(|name| name == column) {
                        sqlx::query(sqlx::AssertSqlSafe(format!(
                            "ALTER TABLE {TABLE} ADD COLUMN {column} {definition}"
                        )))
                        .execute(&mut *transaction)
                        .await
                        .map_err(db_error)?;
                    }
                }
                sqlx::query("DROP INDEX IF EXISTS idx_cipherrun_jobs_idempotency")
                    .execute(&mut *transaction)
                    .await
                    .map_err(db_error)?;
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_{TABLE}_idempotency \
                     ON {TABLE}(tenant_id, principal_id, idempotency_key)"
                )))
                .execute(&mut *transaction)
                .await
                .map_err(db_error)?;
                transaction.commit().await.map_err(db_error)?;
            }
            DatabasePool::Postgres(pool) => {
                // CREATE ... IF NOT EXISTS is not safe against a concurrent
                // CREATE of the same name (it fails on pg_type's unique
                // index), so the DDL of processes starting together runs
                // one at a time under a transaction-scoped advisory lock.
                let mut transaction = pool.begin().await.map_err(db_error)?;
                sqlx::query("SELECT pg_advisory_xact_lock($1)")
                    .bind(SCHEMA_LOCK_KEY)
                    .execute(&mut *transaction)
                    .await
                    .map_err(db_error)?;
                sqlx::query(sqlx::AssertSqlSafe(postgres))
                    .execute(&mut *transaction)
                    .await
                    .map_err(db_error)?;
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "ALTER TABLE {TABLE} ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT '', \
                     ADD COLUMN IF NOT EXISTS completed_at TIMESTAMPTZ, \
                     ADD COLUMN IF NOT EXISTS retry_at TIMESTAMPTZ, \
                     ADD COLUMN IF NOT EXISTS duration_ms BIGINT, \
                     ADD COLUMN IF NOT EXISTS lease_owner TEXT"
                )))
                .execute(&mut *transaction)
                .await
                .map_err(db_error)?;
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "DROP INDEX IF EXISTS idx_{TABLE}_idempotency"
                )))
                .execute(&mut *transaction)
                .await
                .map_err(db_error)?;
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_{TABLE}_idempotency \
                     ON {TABLE}(tenant_id, principal_id, idempotency_key)"
                )))
                .execute(&mut *transaction)
                .await
                .map_err(db_error)?;
                transaction.commit().await.map_err(db_error)?;
            }
        }
        Ok(())
    }

    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(
            event_name = "database.operation",
            operation = "job_queue.recover_expired_leases"
        )
    )]
    async fn recover_expired_leases(&self) -> Result<()> {
        let started = Instant::now();
        let now = Utc::now();
        let select = format!(
            "SELECT id, job_json FROM {TABLE} WHERE {}",
            expired_lease(self.pool.as_ref(), 1)
        );
        let rows: Vec<(String, String)> = match self.pool.as_ref() {
            DatabasePool::Sqlite(pool) => {
                sqlx::query_as(sqlx::AssertSqlSafe(select))
                    .bind(now)
                    .fetch_all(pool)
                    .await
            }
            DatabasePool::Postgres(pool) => {
                sqlx::query_as(sqlx::AssertSqlSafe(select))
                    .bind(now)
                    .fetch_all(pool)
                    .await
            }
        }
        .map_err(db_error)?;
        let mut recovered_expired_leases = 0;
        let mut dead_lettered_lost_jobs = 0;
        let mut dead_lettered_unreadable_jobs = 0;
        for (id, json) in rows {
            let mut job = match serde_json::from_str::<ScanJob>(&json) {
                Ok(job) => job,
                Err(error) => {
                    // A record that cannot be read can never run again.
                    if self
                        .release_expired_lease(&id, "dead_letter", None, Some(now), now)
                        .await?
                        == 1
                    {
                        log_unreadable_job(&id, &error, "dead_lettered");
                        dead_lettered_unreadable_jobs += 1;
                    }
                    continue;
                }
            };
            let requeued = job.recover_lost_attempt();
            let status = if requeued { "queued" } else { "dead_letter" };
            // The status and the stored job change in one statement that
            // applies only while the lease is still expired, so a job another
            // node recovered, or one whose executor renewed it meanwhile, is
            // left alone.
            let json = serde_json::to_string(&job)?;
            if self
                .release_expired_lease(&id, status, Some(json), job.completed_at, now)
                .await?
                == 0
            {
                continue;
            }
            if requeued {
                recovered_expired_leases += 1;
            } else {
                dead_lettered_lost_jobs += 1;
                #[rustfmt::skip]
                tracing::warn!(event_name = "scan_job.dead_lettered", job_id = %id, attempt = job.attempts, error_code = "executor_lost", outcome = "failed", "Scan job's executor stopped during its last attempt; not running it again");
            }
        }
        if recovered_expired_leases > 0
            || dead_lettered_lost_jobs > 0
            || dead_lettered_unreadable_jobs > 0
        {
            tracing::info!(
                event_name = "scan_jobs.database.recovered",
                component = "api.jobs.database",
                operation = "recover_expired_leases",
                recovered_expired_leases,
                dead_lettered_lost_jobs,
                dead_lettered_unreadable_jobs,
                duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                outcome = "success",
                "Recovered persisted scan jobs"
            );
        }
        Ok(())
    }

    /// Ends an expired claim: the job goes to `status` (with `json` as its
    /// stored record, when given) and belongs to no executor. Applies only
    /// while the lease is still expired at `now`; returns the rows changed.
    async fn release_expired_lease(
        &self,
        id: &str,
        status: &str,
        json: Option<String>,
        completed_at: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Result<u64> {
        let update = format!(
            "UPDATE {TABLE} SET status = {}, job_json = COALESCE({}, job_json), lease_until = NULL, lease_owner = NULL, completed_at = {} WHERE id = {} AND {}",
            placeholder(self.pool.as_ref(), 1),
            placeholder(self.pool.as_ref(), 2),
            placeholder(self.pool.as_ref(), 3),
            placeholder(self.pool.as_ref(), 4),
            expired_lease(self.pool.as_ref(), 5)
        );
        match self.pool.as_ref() {
            DatabasePool::Sqlite(pool) => sqlx::query(sqlx::AssertSqlSafe(update))
                .bind(status)
                .bind(json)
                .bind(completed_at)
                .bind(id)
                .bind(now)
                .execute(pool)
                .await
                .map(|result| result.rows_affected()),
            DatabasePool::Postgres(pool) => sqlx::query(sqlx::AssertSqlSafe(update))
                .bind(status)
                .bind(json)
                .bind(completed_at)
                .bind(id)
                .bind(now)
                .execute(pool)
                .await
                .map(|result| result.rows_affected()),
        }
        .map_err(db_error)
    }

    async fn job_exists(&self, id: &str) -> Result<bool> {
        let query = format!(
            "SELECT COUNT(*) FROM {TABLE} WHERE id = {}",
            placeholder(self.pool.as_ref(), 1)
        );
        let count: i64 = match self.pool.as_ref() {
            DatabasePool::Sqlite(pool) => {
                sqlx::query_scalar(sqlx::AssertSqlSafe(query))
                    .bind(id)
                    .fetch_one(pool)
                    .await
            }
            DatabasePool::Postgres(pool) => {
                sqlx::query_scalar(sqlx::AssertSqlSafe(query))
                    .bind(id)
                    .fetch_one(pool)
                    .await
            }
        }
        .map_err(db_error)?;
        Ok(count > 0)
    }

    /// A queued row whose stored job cannot be read can never run: every
    /// claim would fail to load it. It is moved out of the queue to the
    /// dead-letter state (kept for inspection, not counted as active work)
    /// and reported once, without the stored payload.
    async fn dead_letter_unreadable_job(&self, id: &str, error: &serde_json::Error) -> Result<()> {
        let query = format!(
            "UPDATE {TABLE} SET status = 'dead_letter', lease_until = NULL, completed_at = {} \
             WHERE id = {} AND status = 'queued'",
            placeholder(self.pool.as_ref(), 1),
            placeholder(self.pool.as_ref(), 2)
        );
        // The dead-letter time starts the row's retention period, so it is
        // kept for inspection as long as any other finished job.
        let now = Utc::now();
        match self.pool.as_ref() {
            DatabasePool::Sqlite(pool) => sqlx::query(sqlx::AssertSqlSafe(query))
                .bind(now)
                .bind(id)
                .execute(pool)
                .await
                .map(|_| ()),
            DatabasePool::Postgres(pool) => sqlx::query(sqlx::AssertSqlSafe(query))
                .bind(now)
                .bind(id)
                .execute(pool)
                .await
                .map(|_| ()),
        }
        .map_err(db_error)?;
        log_unreadable_job(id, error, "dead_lettered");
        Ok(())
    }

    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(
            event_name = "database.operation",
            operation = "job_queue.active_count"
        )
    )]
    async fn active_count(&self) -> Result<i64> {
        let query = format!("SELECT COUNT(*) FROM {TABLE} WHERE status IN ('queued','running')");
        match self.pool.as_ref() {
            DatabasePool::Sqlite(pool) => {
                sqlx::query_scalar(sqlx::AssertSqlSafe(query))
                    .fetch_one(pool)
                    .await
            }
            DatabasePool::Postgres(pool) => {
                sqlx::query_scalar(sqlx::AssertSqlSafe(query))
                    .fetch_one(pool)
                    .await
            }
        }
        .map_err(db_error)
    }

    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(event_name = "database.operation", operation = "job_queue.load")
    )]
    async fn load(&self, id: &str) -> Result<Option<ScanJob>> {
        let query = format!(
            "SELECT job_json FROM {TABLE} WHERE id = {}",
            placeholder(self.pool.as_ref(), 1)
        );
        let json = match self.pool.as_ref() {
            DatabasePool::Sqlite(pool) => {
                sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(query))
                    .bind(id)
                    .fetch_optional(pool)
                    .await
            }
            DatabasePool::Postgres(pool) => {
                sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(query))
                    .bind(id)
                    .fetch_optional(pool)
                    .await
            }
        }
        .map_err(db_error)?;
        json.map(|json| {
            serde_json::from_str(&json).map_err(|error| {
                log_unreadable_job(id, &error, "rejected");
                unreadable_job_error(id, &error)
            })
        })
        .transpose()
    }

    /// The job an earlier request with the same idempotency key created, if
    /// any; a reused key with a different request is a conflict.
    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(
            event_name = "database.operation",
            operation = "job_queue.idempotent_replay"
        )
    )]
    async fn idempotent_replay(&self, job: &ScanJob) -> Result<Option<String>> {
        let Some(key) = job.idempotency_key.as_deref() else {
            return Ok(None);
        };
        let query = format!(
            "SELECT id, request_fingerprint FROM {TABLE} WHERE tenant_id = {} AND principal_id = {} AND idempotency_key = {}",
            placeholder(self.pool.as_ref(), 1),
            placeholder(self.pool.as_ref(), 2),
            placeholder(self.pool.as_ref(), 3)
        );
        let existing: Option<(String, Option<String>)> = match self.pool.as_ref() {
            DatabasePool::Sqlite(pool) => sqlx::query(sqlx::AssertSqlSafe(query))
                .bind(job.tenant_id.as_deref().unwrap_or(""))
                .bind(&job.principal_id)
                .bind(key)
                .fetch_optional(pool)
                .await
                .map_err(db_error)?
                .map(|row| -> Result<(String, Option<String>)> {
                    Ok((
                        row.try_get("id").map_err(db_error)?,
                        row.try_get("request_fingerprint").map_err(db_error)?,
                    ))
                })
                .transpose()?,
            DatabasePool::Postgres(pool) => sqlx::query(sqlx::AssertSqlSafe(query))
                .bind(job.tenant_id.as_deref().unwrap_or(""))
                .bind(&job.principal_id)
                .bind(key)
                .fetch_optional(pool)
                .await
                .map_err(db_error)?
                .map(|row| -> Result<(String, Option<String>)> {
                    Ok((
                        row.try_get("id").map_err(db_error)?,
                        row.try_get("request_fingerprint").map_err(db_error)?,
                    ))
                })
                .transpose()?,
        };
        if let Some((id, fingerprint)) = existing {
            if fingerprint == job.request_fingerprint {
                return Ok(Some(id));
            }
            return Err(crate::TlsError::InvalidInput {
                message: "Idempotency-Key was already used with a different scan request"
                    .to_string(),
            });
        }
        Ok(None)
    }

    /// Writes an executor's copy of the job when the row is in the state
    /// `guard` requires; a job back in the queue belongs to no claim. Returns
    /// the rows changed.
    async fn write_row(
        &self,
        job: &ScanJob,
        lease_until: Option<DateTime<Utc>>,
        guard: RowGuard<'_>,
    ) -> Result<u64> {
        let json = serde_json::to_string(job)?;
        let status = if job.dead_letter {
            "dead_letter"
        } else {
            status_name(job.status)
        };
        let owner = (!matches!(job.status, ScanStatus::Queued))
            .then_some(job.lease_token.as_deref())
            .flatten();
        let (condition, claim) = match guard {
            RowGuard::Queued => ("status = 'queued'".to_string(), None),
            RowGuard::Claim(token) => (
                format!("{CLAIM_HELD} {}", placeholder(self.pool.as_ref(), 10)),
                Some(token),
            ),
        };
        let query = format!(
            "UPDATE {TABLE} SET status = {}, job_json = {}, lease_until = {}, attempts = {}, completed_at = {}, retry_at = {}, duration_ms = {}, lease_owner = {} WHERE id = {} AND {condition}",
            placeholder(self.pool.as_ref(), 1),
            placeholder(self.pool.as_ref(), 2),
            placeholder(self.pool.as_ref(), 3),
            placeholder(self.pool.as_ref(), 4),
            placeholder(self.pool.as_ref(), 5),
            placeholder(self.pool.as_ref(), 6),
            placeholder(self.pool.as_ref(), 7),
            placeholder(self.pool.as_ref(), 8),
            placeholder(self.pool.as_ref(), 9)
        );
        match self.pool.as_ref() {
            DatabasePool::Sqlite(pool) => {
                let query = sqlx::query(sqlx::AssertSqlSafe(query))
                    .bind(status)
                    .bind(json)
                    .bind(lease_until)
                    .bind(i64::from(job.attempts))
                    .bind(job.completed_at)
                    .bind(job.retry_at)
                    .bind(run_duration_ms(job))
                    .bind(owner)
                    .bind(&job.id);
                let query = match claim {
                    Some(token) => query.bind(token),
                    None => query,
                };
                query
                    .execute(pool)
                    .await
                    .map(|result| result.rows_affected())
            }
            DatabasePool::Postgres(pool) => {
                let query = sqlx::query(sqlx::AssertSqlSafe(query))
                    .bind(status)
                    .bind(json)
                    .bind(lease_until)
                    .bind(i64::from(job.attempts))
                    .bind(job.completed_at)
                    .bind(job.retry_at)
                    .bind(run_duration_ms(job))
                    .bind(owner)
                    .bind(&job.id);
                let query = match claim {
                    Some(token) => query.bind(token),
                    None => query,
                };
                query
                    .execute(pool)
                    .await
                    .map(|result| result.rows_affected())
            }
        }
        .map_err(db_error)
    }

    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(event_name = "database.operation", operation = "job_queue.update_row")
    )]
    async fn update_row(&self, job: &ScanJob, lease_until: Option<DateTime<Utc>>) -> Result<()> {
        let json = serde_json::to_string(job)?;
        let status = if job.dead_letter {
            "dead_letter"
        } else {
            status_name(job.status)
        };
        let query = format!(
            "UPDATE {TABLE} SET status = {}, job_json = {}, lease_until = {}, attempts = {}, completed_at = {}, retry_at = {}, duration_ms = {} WHERE id = {}",
            placeholder(self.pool.as_ref(), 1),
            placeholder(self.pool.as_ref(), 2),
            placeholder(self.pool.as_ref(), 3),
            placeholder(self.pool.as_ref(), 4),
            placeholder(self.pool.as_ref(), 5),
            placeholder(self.pool.as_ref(), 6),
            placeholder(self.pool.as_ref(), 7),
            placeholder(self.pool.as_ref(), 8)
        );
        match self.pool.as_ref() {
            DatabasePool::Sqlite(pool) => sqlx::query(sqlx::AssertSqlSafe(query))
                .bind(status)
                .bind(json)
                .bind(lease_until)
                .bind(i64::from(job.attempts))
                .bind(job.completed_at)
                .bind(job.retry_at)
                .bind(run_duration_ms(job))
                .bind(&job.id)
                .execute(pool)
                .await
                .map(|_| ()),
            DatabasePool::Postgres(pool) => sqlx::query(sqlx::AssertSqlSafe(query))
                .bind(status)
                .bind(json)
                .bind(lease_until)
                .bind(i64::from(job.attempts))
                .bind(job.completed_at)
                .bind(job.retry_at)
                .bind(run_duration_ms(job))
                .bind(&job.id)
                .execute(pool)
                .await
                .map(|_| ()),
        }
        .map_err(db_error)
    }
}

#[async_trait]
impl JobQueue for DatabaseJobQueue {
    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(event_name = "database.operation", operation = "job_queue.enqueue")
    )]
    async fn enqueue(&self, job: ScanJob) -> Result<String> {
        self.ensure_schema().await?;
        if let Some(id) = self.idempotent_replay(&job).await? {
            return Ok(id);
        }

        // An idempotent replay returns the accepted job above even when the
        // queue is full; only a genuinely new job needs free capacity. The
        // capacity check is part of the INSERT, so concurrent submits cannot
        // all see room and overfill the queue: SQLite runs the statement under
        // its single write lock, and PostgreSQL enqueuers serialise on a
        // transaction-scoped advisory lock, so each statement's snapshot sees
        // every insert committed before it.
        let json = serde_json::to_string(&job)?;
        let query = format!(
            "INSERT INTO {TABLE} (id,status,queued_at,job_json,principal_id,tenant_id,idempotency_key,request_fingerprint,lease_until,attempts,completed_at) \
             SELECT {},{},{},{},{},{},{},{},NULL,0,{} \
             WHERE (SELECT COUNT(*) FROM {TABLE} WHERE status IN ('queued','running')) < {} \
             ON CONFLICT DO NOTHING",
            placeholder(self.pool.as_ref(), 1),
            placeholder(self.pool.as_ref(), 2),
            placeholder(self.pool.as_ref(), 3),
            placeholder(self.pool.as_ref(), 4),
            placeholder(self.pool.as_ref(), 5),
            placeholder(self.pool.as_ref(), 6),
            placeholder(self.pool.as_ref(), 7),
            placeholder(self.pool.as_ref(), 8),
            placeholder(self.pool.as_ref(), 9),
            placeholder(self.pool.as_ref(), 10)
        );
        let capacity = i64::try_from(self.max_capacity).unwrap_or(i64::MAX);
        let rows_affected = match self.pool.as_ref() {
            DatabasePool::Sqlite(pool) => sqlx::query(sqlx::AssertSqlSafe(query))
                .bind(&job.id)
                .bind(status_name(job.status))
                .bind(job.queued_at)
                .bind(json)
                .bind(&job.principal_id)
                .bind(job.tenant_id.as_deref().unwrap_or(""))
                .bind(&job.idempotency_key)
                .bind(&job.request_fingerprint)
                .bind(job.completed_at)
                .bind(capacity)
                .execute(pool)
                .await
                .map(|result| result.rows_affected())
                .map_err(db_error)?,
            DatabasePool::Postgres(pool) => {
                let mut transaction = pool.begin().await.map_err(db_error)?;
                sqlx::query("SELECT pg_advisory_xact_lock(hashtext('cipherrun_jobs.enqueue'))")
                    .execute(&mut *transaction)
                    .await
                    .map_err(db_error)?;
                let rows_affected = sqlx::query(sqlx::AssertSqlSafe(query))
                    .bind(&job.id)
                    .bind(status_name(job.status))
                    .bind(job.queued_at)
                    .bind(json)
                    .bind(&job.principal_id)
                    .bind(job.tenant_id.as_deref().unwrap_or(""))
                    .bind(&job.idempotency_key)
                    .bind(&job.request_fingerprint)
                    .bind(job.completed_at)
                    .bind(capacity)
                    .execute(&mut *transaction)
                    .await
                    .map_err(db_error)?
                    .rows_affected();
                transaction.commit().await.map_err(db_error)?;
                rows_affected
            }
        };
        if rows_affected == 0 {
            // A concurrent request with the same idempotency key inserted
            // first: answer with its job, as a sequential replay would.
            if let Some(id) = self.idempotent_replay(&job).await? {
                return Ok(id);
            }
            if self.job_exists(&job.id).await? {
                return Err(crate::TlsError::Other(format!(
                    "Job already exists: {}",
                    job.id
                )));
            }
            tls_bail!("Job queue is full");
        }
        Ok(job.id)
    }

    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(event_name = "database.operation", operation = "job_queue.dequeue")
    )]
    async fn dequeue(&self) -> Result<Option<ScanJob>> {
        self.ensure_schema().await?;
        let _guard = self.claim_lock.lock().await;
        for _ in 0..10 {
            // A job waiting out its retry backoff is left for a later dequeue.
            let select = format!(
                "SELECT id, job_json FROM {TABLE} WHERE status = 'queued' \
                 AND (retry_at IS NULL OR retry_at <= {}) ORDER BY queued_at ASC LIMIT 1",
                placeholder(self.pool.as_ref(), 1)
            );
            let now = Utc::now();
            let row: Option<(String, String)> = match self.pool.as_ref() {
                DatabasePool::Sqlite(pool) => {
                    sqlx::query_as(sqlx::AssertSqlSafe(select))
                        .bind(now)
                        .fetch_optional(pool)
                        .await
                }
                DatabasePool::Postgres(pool) => {
                    sqlx::query_as(sqlx::AssertSqlSafe(select))
                        .bind(now)
                        .fetch_optional(pool)
                        .await
                }
            }
            .map_err(db_error)?;
            let Some((id, json)) = row else {
                return Ok(None);
            };
            let mut job = match serde_json::from_str::<ScanJob>(&json) {
                Ok(job) => job,
                Err(error) => {
                    self.dead_letter_unreadable_job(&id, &error).await?;
                    continue;
                }
            };
            // The claim, its token and the started record are one write that
            // applies only while the job is still queued, so a cancellation
            // or another node's claim in between wins.
            job.mark_started();
            job.lease_token = Some(uuid::Uuid::new_v4().to_string());
            let lease = Utc::now() + Duration::seconds(LEASE_SECONDS);
            if self.write_row(&job, Some(lease), RowGuard::Queued).await? == 1 {
                return Ok(Some(job));
            }
        }
        Ok(None)
    }

    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(event_name = "database.operation", operation = "job_queue.get")
    )]
    async fn get_job(&self, id: &str) -> Result<Option<ScanJob>> {
        self.ensure_schema().await?;
        self.load(id).await
    }

    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(event_name = "database.operation", operation = "job_queue.update")
    )]
    async fn update_job(&self, job: &ScanJob) -> Result<()> {
        self.ensure_schema().await?;
        let lease = if matches!(job.status, ScanStatus::Running) {
            Some(Utc::now() + Duration::seconds(LEASE_SECONDS))
        } else {
            None
        };
        self.update_row(job, lease).await
    }

    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(
            event_name = "database.operation",
            operation = "job_queue.update_preserving_cancelled"
        )
    )]
    async fn update_job_preserving_cancelled(&self, job: &ScanJob) -> Result<super::JobUpdate> {
        self.ensure_schema().await?;
        let lease = if matches!(job.status, ScanStatus::Running) {
            Some(Utc::now() + Duration::seconds(LEASE_SECONDS))
        } else {
            None
        };
        let claim = RowGuard::Claim(job.lease_token.as_deref());
        if self.write_row(job, lease, claim).await? == 1 {
            return Ok(super::JobUpdate::Saved);
        }
        let query = format!(
            "SELECT status FROM {TABLE} WHERE id = {}",
            placeholder(self.pool.as_ref(), 1)
        );
        let status: Option<String> = match self.pool.as_ref() {
            DatabasePool::Sqlite(pool) => {
                sqlx::query_scalar(sqlx::AssertSqlSafe(query))
                    .bind(&job.id)
                    .fetch_optional(pool)
                    .await
            }
            DatabasePool::Postgres(pool) => {
                sqlx::query_scalar(sqlx::AssertSqlSafe(query))
                    .bind(&job.id)
                    .fetch_optional(pool)
                    .await
            }
        }
        .map_err(db_error)?;
        Ok(if status.as_deref() == Some("cancelled") {
            super::JobUpdate::Cancelled
        } else {
            super::JobUpdate::LeaseLost
        })
    }

    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(event_name = "database.operation", operation = "job_queue.requeue")
    )]
    async fn requeue(&self, job: ScanJob) -> Result<()> {
        // The row already exists, so enqueue would fail and leave the claim
        // (status running, lease held) stranded until the lease expires.
        self.update_job_preserving_cancelled(&job).await.map(|_| ())
    }

    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(event_name = "database.operation", operation = "job_queue.renew_lease")
    )]
    async fn renew_lease(&self, job: &ScanJob) -> Result<bool> {
        self.ensure_schema().await?;
        // A cancelled job keeps its claim (its executor stops when it sees
        // the status), so the claim is held while the row carries its token
        // and is running or cancelled; only a running one is extended.
        let query = format!(
            "UPDATE {TABLE} SET lease_until = CASE WHEN status = 'running' THEN {} ELSE lease_until END \
             WHERE id = {} AND status IN ('running','cancelled') AND lease_owner IS NOT DISTINCT FROM {}",
            placeholder(self.pool.as_ref(), 1),
            placeholder(self.pool.as_ref(), 2),
            placeholder(self.pool.as_ref(), 3)
        );
        let lease = Utc::now() + Duration::seconds(LEASE_SECONDS);
        let token = job.lease_token.as_deref();
        let affected = match self.pool.as_ref() {
            DatabasePool::Sqlite(pool) => sqlx::query(sqlx::AssertSqlSafe(query))
                .bind(lease)
                .bind(&job.id)
                .bind(token)
                .execute(pool)
                .await
                .map(|result| result.rows_affected()),
            DatabasePool::Postgres(pool) => sqlx::query(sqlx::AssertSqlSafe(query))
                .bind(lease)
                .bind(&job.id)
                .bind(token)
                .execute(pool)
                .await
                .map(|result| result.rows_affected()),
        }
        .map_err(db_error)?;
        Ok(affected == 1)
    }

    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(
            event_name = "database.operation",
            operation = "job_queue.retry_or_dead_letter"
        )
    )]
    async fn retry_or_dead_letter(
        &self,
        job: &ScanJob,
        error: &str,
        max_attempts: u32,
        retry_at: DateTime<Utc>,
    ) -> Result<super::RetryDisposition> {
        self.ensure_schema().await?;
        let mut next = self.load(&job.id).await?.ok_or_else(|| {
            crate::TlsError::DatabaseError(format!("Retry job disappeared: {}", job.id))
        })?;
        // The guarded write keeps a cancellation that won the race with the
        // failure (a cancelled job is neither rerun nor recorded as failed)
        // and a claim another executor took after this attempt's lease
        // expired.
        next.lease_token = job.lease_token.clone();
        let requeued = next.attempts < max_attempts;
        if requeued {
            next.schedule_retry(error, retry_at);
        } else {
            next.mark_dead_letter(error);
        }
        Ok(match self.update_job_preserving_cancelled(&next).await? {
            super::JobUpdate::Saved if requeued => super::RetryDisposition::Requeued { retry_at },
            super::JobUpdate::Saved => super::RetryDisposition::DeadLettered,
            super::JobUpdate::Cancelled => super::RetryDisposition::Cancelled,
            super::JobUpdate::LeaseLost => super::RetryDisposition::LeaseLost,
        })
    }

    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(event_name = "database.operation", operation = "job_queue.cancel")
    )]
    async fn cancel_job(&self, id: &str) -> Result<bool> {
        self.ensure_schema().await?;
        let Some(mut job) = self.load(id).await? else {
            return Ok(false);
        };
        if !matches!(job.status, ScanStatus::Queued | ScanStatus::Running) {
            return Ok(false);
        }
        job.mark_cancelled();
        let query = format!(
            "UPDATE {TABLE} SET status = {}, job_json = {}, lease_until = NULL, retry_at = NULL, completed_at = {} \
             WHERE id = {} AND status IN ('queued','running')",
            placeholder(self.pool.as_ref(), 1),
            placeholder(self.pool.as_ref(), 2),
            placeholder(self.pool.as_ref(), 3),
            placeholder(self.pool.as_ref(), 4)
        );
        let json = serde_json::to_string(&job)?;
        let result = match self.pool.as_ref() {
            DatabasePool::Sqlite(pool) => sqlx::query(sqlx::AssertSqlSafe(query))
                .bind(status_name(job.status))
                .bind(json)
                .bind(job.completed_at)
                .bind(id)
                .execute(pool)
                .await
                .map(|result| result.rows_affected()),
            DatabasePool::Postgres(pool) => sqlx::query(sqlx::AssertSqlSafe(query))
                .bind(status_name(job.status))
                .bind(json)
                .bind(job.completed_at)
                .bind(id)
                .execute(pool)
                .await
                .map(|result| result.rows_affected()),
        }
        .map_err(db_error)?;
        Ok(result == 1)
    }

    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(event_name = "database.operation", operation = "job_queue.length")
    )]
    async fn queue_length(&self) -> Result<usize> {
        self.ensure_schema().await?;
        let query = format!("SELECT COUNT(*) FROM {TABLE} WHERE status = 'queued'");
        let count: i64 = match self.pool.as_ref() {
            DatabasePool::Sqlite(pool) => {
                sqlx::query_scalar(sqlx::AssertSqlSafe(query))
                    .fetch_one(pool)
                    .await
            }
            DatabasePool::Postgres(pool) => {
                sqlx::query_scalar(sqlx::AssertSqlSafe(query))
                    .fetch_one(pool)
                    .await
            }
        }
        .map_err(db_error)?;
        db_count_to_usize(count, "queue count")
    }

    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(event_name = "database.operation", operation = "job_queue.list")
    )]
    async fn list_jobs(&self) -> Result<Vec<ScanJob>> {
        self.ensure_schema().await?;
        let query = format!("SELECT id, job_json FROM {TABLE} ORDER BY queued_at ASC");
        let rows = match self.pool.as_ref() {
            DatabasePool::Sqlite(pool) => {
                sqlx::query_as::<_, (String, String)>(sqlx::AssertSqlSafe(query))
                    .fetch_all(pool)
                    .await
            }
            DatabasePool::Postgres(pool) => {
                sqlx::query_as::<_, (String, String)>(sqlx::AssertSqlSafe(query))
                    .fetch_all(pool)
                    .await
            }
        }
        .map_err(db_error)?;
        // One damaged record must not hide every other job: it is reported
        // and left out of the list (get_job still answers for it).
        Ok(rows
            .into_iter()
            .filter_map(|(id, json)| match serde_json::from_str(&json) {
                Ok(job) => Some(job),
                Err(error) => {
                    log_unreadable_job(&id, &error, "skipped");
                    None
                }
            })
            .collect())
    }

    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(
            event_name = "database.operation",
            operation = "job_queue.active_jobs_count"
        )
    )]
    async fn active_jobs_count(&self) -> Result<usize> {
        self.ensure_schema().await?;
        let count = self.active_count().await?;
        db_count_to_usize(count, "active count")
    }

    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(
            event_name = "database.operation",
            operation = "job_queue.prune_expired"
        )
    )]
    async fn prune_expired(&self) -> Result<usize> {
        let Some(retention) = self.retention else {
            return Ok(0);
        };
        self.ensure_schema().await?;
        let cutoff = Utc::now() - retention;
        // Retention reads the row's own columns, never the stored job, so a
        // record that cannot be decoded still expires. Rows written before
        // the completed_at column existed fall back to their queue time.
        let query = format!(
            "DELETE FROM {TABLE} \
             WHERE status IN ('completed','failed','cancelled','dead_letter') \
             AND COALESCE(completed_at, queued_at) <= {}",
            placeholder(self.pool.as_ref(), 1)
        );
        let deleted = match self.pool.as_ref() {
            DatabasePool::Sqlite(pool) => sqlx::query(sqlx::AssertSqlSafe(query))
                .bind(cutoff)
                .execute(pool)
                .await
                .map(|result| result.rows_affected()),
            DatabasePool::Postgres(pool) => sqlx::query(sqlx::AssertSqlSafe(query))
                .bind(cutoff)
                .execute(pool)
                .await
                .map(|result| result.rows_affected()),
        }
        .map_err(db_error)?;
        Ok(usize::try_from(deleted).unwrap_or(usize::MAX))
    }

    /// Counted in SQL from the row columns, so every API node and worker
    /// sharing the table reports the same figures without loading results.
    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(event_name = "database.operation", operation = "job_queue.totals")
    )]
    async fn job_totals(&self, owner: Option<super::JobOwner<'_>>) -> Result<super::JobTotals> {
        self.ensure_schema().await?;
        let sum = |condition: &str| {
            format!("CAST(COALESCE(SUM(CASE WHEN {condition} THEN 1 ELSE 0 END), 0) AS BIGINT)")
        };
        let owner_filter = if owner.is_some() {
            format!(
                " WHERE principal_id = {} AND tenant_id = {}",
                placeholder(self.pool.as_ref(), 3),
                placeholder(self.pool.as_ref(), 4)
            )
        } else {
            String::new()
        };
        let query = format!(
            "SELECT COUNT(*), {}, {}, \
             CAST(COALESCE(SUM(CASE WHEN status = 'completed' THEN duration_ms END), 0) AS BIGINT), \
             {}, {}, {} FROM {TABLE}{owner_filter}",
            sum("status = 'completed'"),
            sum("status IN ('failed','dead_letter')"),
            sum("status = 'completed' AND duration_ms IS NOT NULL"),
            sum(&format!(
                "queued_at >= {}",
                placeholder(self.pool.as_ref(), 1)
            )),
            sum(&format!(
                "queued_at >= {}",
                placeholder(self.pool.as_ref(), 2)
            )),
        );
        let now = Utc::now();
        let day = now - Duration::days(1);
        let week = now - Duration::days(7);
        let principal = owner.map(|owner| owner.principal_id);
        let tenant = owner.map(|owner| owner.tenant_id.unwrap_or(""));
        type Row = (i64, i64, i64, i64, i64, i64, i64);
        let row: Row = match self.pool.as_ref() {
            DatabasePool::Sqlite(pool) => {
                let query = sqlx::query_as(sqlx::AssertSqlSafe(query))
                    .bind(day)
                    .bind(week);
                let query = match (principal, tenant) {
                    (Some(principal), Some(tenant)) => query.bind(principal).bind(tenant),
                    _ => query,
                };
                query.fetch_one(pool).await
            }
            DatabasePool::Postgres(pool) => {
                let query = sqlx::query_as(sqlx::AssertSqlSafe(query))
                    .bind(day)
                    .bind(week);
                let query = match (principal, tenant) {
                    (Some(principal), Some(tenant)) => query.bind(principal).bind(tenant),
                    _ => query,
                };
                query.fetch_one(pool).await
            }
        }
        .map_err(db_error)?;
        let (total, completed, failed, duration_ms, timed, last_day, last_week) = row;
        Ok(super::JobTotals {
            total: db_total(total)?,
            completed: db_total(completed)?,
            failed: db_total(failed)?,
            completed_duration_ms: db_total(duration_ms)?,
            timed_completions: db_total(timed)?,
            queued_last_24h: db_total(last_day)?,
            queued_last_7d: db_total(last_week)?,
        })
    }
}

/// The row state a [`DatabaseJobQueue::write_row`] applies in.
enum RowGuard<'a> {
    /// Still queued: the write is a new claim.
    Queued,
    /// Not cancelled and still under the claim with this token (none for a
    /// job that was never claimed).
    Claim(Option<&'a str>),
}

/// The condition of a running job whose lease ended before the timestamp
/// bound at `index`.
fn expired_lease(pool: &DatabasePool, index: usize) -> String {
    format!(
        "status = 'running' AND lease_until IS NOT NULL AND lease_until < {}",
        placeholder(pool, index)
    )
}

fn status_name(status: ScanStatus) -> &'static str {
    match status {
        ScanStatus::Queued => "queued",
        ScanStatus::Running => "running",
        ScanStatus::Completed => "completed",
        ScanStatus::Failed => "failed",
        ScanStatus::Cancelled => "cancelled",
    }
}

/// Stable class of a JSON decoding error; its message can quote the payload.
fn json_error_category(error: &serde_json::Error) -> &'static str {
    match error.classify() {
        serde_json::error::Category::Io => "io",
        serde_json::error::Category::Syntax => "syntax",
        serde_json::error::Category::Data => "data",
        serde_json::error::Category::Eof => "eof",
    }
}

/// Reports a stored job that cannot be decoded: its ID and the decoder's
/// error class, never the payload (the error message can quote it).
fn log_unreadable_job(id: &str, error: &serde_json::Error, outcome: &'static str) {
    #[rustfmt::skip]
    tracing::error!(event_name = "scan_jobs.database.unreadable_job", component = "api.jobs.database", job_id = %id, error_type = "parse", error_category = json_error_category(error), outcome, "Stored scan job could not be read");
}

fn unreadable_job_error(id: &str, error: &serde_json::Error) -> crate::TlsError {
    crate::TlsError::UnreadableStoredJob {
        id: id.to_string(),
        category: json_error_category(error),
    }
}

fn placeholder(pool: &DatabasePool, index: usize) -> String {
    match pool {
        DatabasePool::Sqlite(_) => "?".to_string(),
        DatabasePool::Postgres(_) => format!("${index}"),
    }
}

fn db_error(error: sqlx::Error) -> crate::TlsError {
    crate::TlsError::DatabaseError(format!("Database job queue error: {error}"))
}

/// The run time a completed job stores in the `duration_ms` column.
fn run_duration_ms(job: &ScanJob) -> Option<i64> {
    job.run_duration_ms()
        .map(|duration| i64::try_from(duration).unwrap_or(i64::MAX))
}

fn db_total(count: i64) -> Result<u64> {
    u64::try_from(count)
        .map_err(|_| crate::TlsError::DatabaseError("Invalid job total".to_string()))
}

fn db_count_to_usize(count: i64, description: &str) -> Result<usize> {
    usize::try_from(count)
        .map_err(|_| crate::TlsError::DatabaseError(format!("Invalid {description}")))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{DatabaseConfig, DatabasePool};

    #[test]
    fn status_name_maps_every_scan_state_for_persistence() {
        for (status, expected) in [
            (ScanStatus::Queued, "queued"),
            (ScanStatus::Running, "running"),
            (ScanStatus::Completed, "completed"),
            (ScanStatus::Failed, "failed"),
            (ScanStatus::Cancelled, "cancelled"),
        ] {
            assert_eq!(status_name(status), expected);
        }
    }

    #[test]
    fn database_count_conversion_rejects_negative_counts() {
        assert_eq!(db_count_to_usize(0, "queue count").unwrap(), 0);
        assert!(matches!(
            db_count_to_usize(-1, "queue count"),
            Err(crate::TlsError::DatabaseError(message)) if message == "Invalid queue count"
        ));
        assert!(matches!(
            db_count_to_usize(-1, "active count"),
            Err(crate::TlsError::DatabaseError(message)) if message == "Invalid active count"
        ));
    }

    #[tokio::test]
    async fn sqlite_queue_reports_closed_database_pool_errors() {
        let directory = tempfile::tempdir().expect("test directory should be created");
        let pool = Arc::new(
            DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
                .await
                .expect("SQLite pool should open"),
        );
        let queue = DatabaseJobQueue::new(pool, 10, None);

        if let DatabasePool::Sqlite(pool) = queue.pool.as_ref() {
            pool.close().await;
        }

        let error = queue
            .queue_length()
            .await
            .expect_err("closed database pool should return an error");
        assert!(matches!(error, crate::TlsError::DatabaseError(_)));
    }

    #[tokio::test]
    async fn sqlite_database_queue_persists_and_recovers_jobs() {
        use std::io::Write;
        use std::sync::Mutex as StdMutex;

        struct CapturedWriter(Arc<StdMutex<Vec<u8>>>);

        impl Write for CapturedWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let directory = tempfile::tempdir().unwrap();
        let pool = Arc::new(
            DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
                .await
                .unwrap(),
        );
        let queue = DatabaseJobQueue::new(pool, 10, Some(Duration::days(7)));
        let job = ScanJob::new("example.com:443".to_string(), Default::default(), None);
        let id = queue.enqueue(job).await.unwrap();
        let claimed = queue.dequeue().await.unwrap().unwrap();
        assert_eq!(claimed.id, id);
        assert_eq!(claimed.status, ScanStatus::Running);
        assert_eq!(claimed.attempts, 1);
        assert!(queue.renew_lease(&claimed).await.unwrap());
        assert_eq!(queue.active_jobs_count().await.unwrap(), 1);

        if let DatabasePool::Sqlite(pool) = queue.pool.as_ref() {
            sqlx::query("UPDATE cipherrun_jobs SET lease_until = ? WHERE id = ?")
                .bind(Utc::now() - Duration::hours(2))
                .bind(&id)
                .execute(pool)
                .await
                .unwrap();
        }
        let recovered = DatabaseJobQueue::new(queue.pool.clone(), 10, Some(Duration::days(7)));
        let output = Arc::new(StdMutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer({
                let output = output.clone();
                move || CapturedWriter(output.clone())
            })
            .finish();
        let dispatch = crate::test_tracing::dispatch(subscriber);
        let _guard = crate::test_tracing::set_dispatch(&dispatch);
        let recovered_job = recovered.get_job(&id).await.unwrap().unwrap();
        assert_eq!(recovered_job.status, ScanStatus::Queued);
        assert!(recovered_job.started_at.is_none());

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(output.contains("scan_jobs.database.recovered"), "{output}");
        assert!(output.contains("recovered_expired_leases=1"), "{output}");
        assert!(output.contains("outcome=\"success\""), "{output}");
        assert!(!output.contains("example.com"), "{output}");
    }

    /// A claim used to last an hour, so a job whose worker was killed
    /// mid-scan stayed running, out of reach of every other worker, for up
    /// to an hour although the lease is renewed every 30 s.
    #[tokio::test]
    async fn sqlite_claims_expire_soon_after_their_renewals_stop() {
        let directory = tempfile::tempdir().unwrap();
        let pool = Arc::new(
            DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
                .await
                .unwrap(),
        );
        let queue = DatabaseJobQueue::new(pool, 10, None);
        let id = queue
            .enqueue(ScanJob::new(
                "example.com:443".to_string(),
                Default::default(),
                None,
            ))
            .await
            .unwrap();
        let claimed = queue.dequeue().await.unwrap().unwrap();
        assert!(queue.renew_lease(&claimed).await.unwrap());
        let DatabasePool::Sqlite(sqlite) = queue.pool.as_ref() else {
            unreachable!("test config creates a SQLite pool")
        };
        let lease_until: DateTime<Utc> =
            sqlx::query_scalar("SELECT lease_until FROM cipherrun_jobs WHERE id = ?")
                .bind(&id)
                .fetch_one(sqlite)
                .await
                .unwrap();
        assert!(
            lease_until <= Utc::now() + Duration::minutes(2),
            "{lease_until}"
        );
    }

    async fn row_status(queue: &DatabaseJobQueue, id: &str) -> String {
        let status = format!(
            "SELECT status FROM {TABLE} WHERE id = {}",
            placeholder(queue.pool.as_ref(), 1)
        );
        match queue.pool.as_ref() {
            DatabasePool::Sqlite(pool) => {
                sqlx::query_scalar(sqlx::AssertSqlSafe(status))
                    .bind(id)
                    .fetch_one(pool)
                    .await
            }
            DatabasePool::Postgres(pool) => {
                sqlx::query_scalar(sqlx::AssertSqlSafe(status))
                    .bind(id)
                    .fetch_one(pool)
                    .await
            }
        }
        .unwrap()
    }

    /// A job whose executor stopped (crash, kill -9, lost database) used to
    /// go back to the queue however often that happened, so a scan that
    /// crashes its worker crashed every worker in turn, forever. The lost
    /// attempt counts: on its last attempt the job is dead-lettered.
    async fn assert_lost_last_attempts_are_dead_lettered(queue: &DatabaseJobQueue) {
        let mut ids = Vec::new();
        for (target, attempts_before) in [
            ("last.test:443", 2),
            ("first.test:443", 0),
            ("unreadable.test:443", 2),
        ] {
            let mut job = ScanJob::new(target.to_string(), Default::default(), None);
            job.attempts = attempts_before;
            ids.push(queue.enqueue(job).await.unwrap());
        }
        for _ in &ids {
            queue.dequeue().await.unwrap().unwrap();
        }
        let expire = format!(
            "UPDATE {TABLE} SET lease_until = {}, job_json = COALESCE({}, job_json) WHERE id = {}",
            placeholder(queue.pool.as_ref(), 1),
            placeholder(queue.pool.as_ref(), 2),
            placeholder(queue.pool.as_ref(), 3)
        );
        let expired = Utc::now() - Duration::seconds(LEASE_SECONDS + 1);
        for (id, json) in ids.iter().zip([None, None, Some("{unreadable")]) {
            match queue.pool.as_ref() {
                DatabasePool::Sqlite(pool) => sqlx::query(sqlx::AssertSqlSafe(expire.clone()))
                    .bind(expired)
                    .bind(json)
                    .bind(id)
                    .execute(pool)
                    .await
                    .map(|_| ()),
                DatabasePool::Postgres(pool) => sqlx::query(sqlx::AssertSqlSafe(expire.clone()))
                    .bind(expired)
                    .bind(json)
                    .bind(id)
                    .execute(pool)
                    .await
                    .map(|_| ()),
            }
            .unwrap();
        }

        queue.recover_expired_leases().await.unwrap();
        let last = queue.get_job(&ids[0]).await.unwrap().unwrap();
        assert_eq!(
            (last.status, last.dead_letter, last.attempts),
            (ScanStatus::Failed, true, 3)
        );
        assert!(last.completed_at.is_some());
        assert!(
            last.error
                .as_deref()
                .unwrap()
                .contains("each of its 3 attempts"),
            "{last:?}"
        );
        let first = queue.get_job(&ids[1]).await.unwrap().unwrap();
        assert_eq!(first.status, ScanStatus::Queued);
        assert_eq!(row_status(queue, &ids[0]).await, "dead_letter");
        // The unreadable record is dead-lettered as unreadable.
        assert_eq!(row_status(queue, &ids[2]).await, "dead_letter");
        assert_eq!(queue.dequeue().await.unwrap().unwrap().id, ids[1]);
    }

    /// An executor that stalled past its lease (A) used to go on renewing,
    /// saving progress and finishing the job after another executor (B)
    /// reclaimed it, overwriting B's attempt. Every write of A's claim is
    /// now refused, and B's claim is untouched.
    async fn assert_stale_claims_are_fenced(queue: &DatabaseJobQueue) {
        use crate::api::jobs::JobUpdate;

        let id = queue
            .enqueue(ScanJob::new(
                "fenced.test:443".to_string(),
                Default::default(),
                None,
            ))
            .await
            .unwrap();
        let claim_a = queue.dequeue().await.unwrap().unwrap();
        assert!(queue.renew_lease(&claim_a).await.unwrap());
        execute_test_sql(
            queue,
            &format!("UPDATE {TABLE} SET lease_until = '2000-01-01 00:00:00+00:00' WHERE id = $id"),
            &id,
        )
        .await;
        queue.recover_expired_leases().await.unwrap();
        let claim_b = queue.dequeue().await.unwrap().unwrap();
        assert_eq!(claim_b.attempts, 2);
        assert_ne!(claim_a.lease_token, claim_b.lease_token);

        assert!(!queue.renew_lease(&claim_a).await.unwrap());
        let mut progress_a = claim_a.clone();
        progress_a.update_progress(50, "stale".to_string());
        let mut completed_a = claim_a.clone();
        completed_a.mark_completed(Default::default());
        for stale in [&progress_a, &completed_a] {
            assert_eq!(
                queue.update_job_preserving_cancelled(stale).await.unwrap(),
                JobUpdate::LeaseLost
            );
        }
        for max_attempts in [3, 0] {
            assert_eq!(
                queue
                    .retry_or_dead_letter(&claim_a, "stale", max_attempts, Utc::now())
                    .await
                    .unwrap(),
                super::super::RetryDisposition::LeaseLost
            );
        }
        let mut released_a = claim_a.clone();
        released_a.release_claim();
        queue.requeue(released_a).await.unwrap();

        let stored = queue.get_job(&id).await.unwrap().unwrap();
        assert_eq!(
            (stored.status, stored.attempts, stored.progress),
            (ScanStatus::Running, 2, 0)
        );
        assert_eq!(row_status(queue, &id).await, "running");
        assert!(queue.renew_lease(&claim_b).await.unwrap());
        // A cancelled job keeps its claim: B learns of the cancellation from
        // the status, not as a lost lease.
        assert!(queue.cancel_job(&id).await.unwrap());
        assert!(queue.renew_lease(&claim_b).await.unwrap());
        assert!(!queue.renew_lease(&claim_a).await.unwrap());
        assert_eq!(
            queue
                .update_job_preserving_cancelled(&claim_b)
                .await
                .unwrap(),
            JobUpdate::Cancelled
        );
    }

    /// Recovery used to run on every queue operation (a running job's
    /// 200 ms status poll included) and to parse every queued row each time.
    /// It now runs once per interval, so an expired lease waits for the next
    /// run.
    #[tokio::test]
    async fn sqlite_recovery_runs_once_per_interval() {
        let directory = tempfile::tempdir().unwrap();
        let pool = Arc::new(
            DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
                .await
                .unwrap(),
        );
        let queue = DatabaseJobQueue::new(pool, 10, None);
        let id = queue
            .enqueue(ScanJob::new(
                "interval.test:443".to_string(),
                Default::default(),
                None,
            ))
            .await
            .unwrap();
        queue.dequeue().await.unwrap().unwrap();
        execute_test_sql(
            &queue,
            "UPDATE cipherrun_jobs SET lease_until = '2000-01-01 00:00:00+00:00' WHERE id = $id",
            &id,
        )
        .await;
        for _ in 0..3 {
            assert_eq!(
                queue.get_job(&id).await.unwrap().unwrap().status,
                ScanStatus::Running
            );
        }
        *queue.last_recovery.lock().unwrap() = Instant::now().checked_sub(RECOVERY_INTERVAL);
        assert_eq!(
            queue.get_job(&id).await.unwrap().unwrap().status,
            ScanStatus::Queued
        );
    }

    /// A claim or recovery whose row changed under it (another node claimed,
    /// recovered or renewed it first) leaves the row alone: the status and
    /// the stored job change only together, in one conditional statement.
    #[tokio::test]
    async fn sqlite_claims_and_recoveries_overtaken_by_another_writer_change_nothing() {
        let directory = tempfile::tempdir().unwrap();
        let pool = Arc::new(
            DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
                .await
                .unwrap(),
        );
        let queue = DatabaseJobQueue::new(pool.clone(), 10, None);
        let ids = [
            queue
                .enqueue(ScanJob::new(
                    "readable.test:443".to_string(),
                    Default::default(),
                    None,
                ))
                .await
                .unwrap(),
            queue
                .enqueue(ScanJob::new(
                    "unreadable.test:443".to_string(),
                    Default::default(),
                    None,
                ))
                .await
                .unwrap(),
        ];
        queue.dequeue().await.unwrap().unwrap();
        queue.dequeue().await.unwrap().unwrap();
        for id in &ids {
            execute_test_sql(
                &queue,
                "UPDATE cipherrun_jobs SET lease_until = '2000-01-01 00:00:00+00:00' WHERE id = $id",
                id,
            )
            .await;
        }
        execute_test_sql(&queue, CORRUPT_JSON, &ids[1]).await;
        let DatabasePool::Sqlite(sqlite) = pool.as_ref() else {
            unreachable!("test config creates a SQLite pool")
        };
        // Stands in for the other writer winning: every status change is
        // skipped.
        sqlx::query(
            "CREATE TRIGGER overtaken BEFORE UPDATE OF status ON cipherrun_jobs \
             BEGIN SELECT RAISE(IGNORE); END",
        )
        .execute(sqlite)
        .await
        .unwrap();
        queue.recover_expired_leases().await.unwrap();
        for id in &ids {
            assert_eq!(row_status(&queue, id).await, "running");
        }
        sqlx::query("DROP TRIGGER overtaken")
            .execute(sqlite)
            .await
            .unwrap();
        sqlx::query("UPDATE cipherrun_jobs SET status = 'cancelled'")
            .execute(sqlite)
            .await
            .unwrap();
        queue
            .enqueue(ScanJob::new(
                "claimed-elsewhere.test:443".to_string(),
                Default::default(),
                None,
            ))
            .await
            .unwrap();
        sqlx::query(
            "CREATE TRIGGER claimed_elsewhere BEFORE UPDATE OF status ON cipherrun_jobs \
             WHEN NEW.status = 'running' BEGIN SELECT RAISE(IGNORE); END",
        )
        .execute(sqlite)
        .await
        .unwrap();
        assert!(queue.dequeue().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn sqlite_stale_claims_are_fenced() {
        let directory = tempfile::tempdir().unwrap();
        let pool = Arc::new(
            DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
                .await
                .unwrap(),
        );
        assert_stale_claims_are_fenced(&DatabaseJobQueue::new(pool, 10, None)).await;
    }

    #[tokio::test]
    #[cfg(feature = "db-postgres")]
    async fn postgres_stale_claims_are_fenced() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let options = PgConnectOptions::from_str(&url).expect("test URL should be valid");
        let admin = PgPoolOptions::new()
            .connect_with(options.clone())
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!("cipherrun_test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .unwrap();
        let pool = PgPoolOptions::new()
            .connect_with(options.options([("search_path", schema.as_str())]))
            .await
            .unwrap();
        let queue = DatabaseJobQueue::new(Arc::new(DatabasePool::Postgres(pool.clone())), 10, None);
        assert_stale_claims_are_fenced(&queue).await;
        pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn sqlite_lost_last_attempts_are_dead_lettered() {
        let directory = tempfile::tempdir().unwrap();
        let pool = Arc::new(
            DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
                .await
                .unwrap(),
        );
        assert_lost_last_attempts_are_dead_lettered(&DatabaseJobQueue::new(pool, 10, None)).await;
    }

    #[tokio::test]
    #[cfg(feature = "db-postgres")]
    async fn postgres_lost_last_attempts_are_dead_lettered() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let options = PgConnectOptions::from_str(&url).expect("test URL should be valid");
        let admin = PgPoolOptions::new()
            .connect_with(options.clone())
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!("cipherrun_test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .expect("isolated job queue schema should be created");
        let pool = PgPoolOptions::new()
            .connect_with(options.options([("search_path", schema.as_str())]))
            .await
            .expect("isolated job queue schema should accept connections");
        let queue = DatabaseJobQueue::new(Arc::new(DatabasePool::Postgres(pool.clone())), 10, None);
        assert_lost_last_attempts_are_dead_lettered(&queue).await;
        pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await
            .expect("isolated job queue schema should be dropped");
    }

    #[tokio::test]
    async fn postgres_claim_dead_letters_unreadable_queued_jobs() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let options = PgConnectOptions::from_str(&url).expect("test URL should be valid");
        let admin = PgPoolOptions::new()
            .connect_with(options.clone())
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!("cipherrun_test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .expect("isolated job queue schema should be created");
        let pool = PgPoolOptions::new()
            .connect_with(options.options([("search_path", schema.as_str())]))
            .await
            .expect("isolated job queue schema should accept connections");
        let queue = DatabaseJobQueue::new(Arc::new(DatabasePool::Postgres(pool.clone())), 10, None);
        let id = queue
            .enqueue(ScanJob::new(
                "corrupt.example:443".to_string(),
                Default::default(),
                None,
            ))
            .await
            .unwrap();
        let healthy = queue
            .enqueue(ScanJob::new(
                "healthy.example:443".to_string(),
                Default::default(),
                None,
            ))
            .await
            .unwrap();
        sqlx::query("UPDATE cipherrun_jobs SET job_json = '{\"broken\": [' WHERE id = $1")
            .bind(&id)
            .execute(&pool)
            .await
            .unwrap();

        let claimed = queue.dequeue().await.unwrap().expect("healthy job runs");
        assert_eq!(claimed.id, healthy);
        assert!(queue.dequeue().await.unwrap().is_none());
        let status: String = sqlx::query_scalar("SELECT status FROM cipherrun_jobs WHERE id = $1")
            .bind(&id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(status, "dead_letter");

        pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await
            .expect("isolated job queue schema should be dropped");
    }

    #[tokio::test]
    async fn sqlite_idempotency_is_scoped_by_tenant_and_principal() {
        let directory = tempfile::tempdir().unwrap();
        let pool = Arc::new(
            DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
                .await
                .unwrap(),
        );
        let queue = DatabaseJobQueue::new(pool, 10, None);

        let mut tenant_a = ScanJob::new_owned(
            "example.com:443".to_string(),
            Default::default(),
            None,
            "shared-principal".to_string(),
            "key-a".to_string(),
            Some("tenant-a".to_string()),
        );
        tenant_a.idempotency_key = Some("same-request".to_string());
        tenant_a.request_fingerprint = Some("fingerprint".to_string());
        let first_id = queue.enqueue(tenant_a.clone()).await.unwrap();

        let replay_id = queue.enqueue(tenant_a.clone()).await.unwrap();
        assert_eq!(replay_id, first_id);

        // A replay still returns the accepted job when the queue is full.
        let full = DatabaseJobQueue::new(
            Arc::new(
                DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("full.db")))
                    .await
                    .unwrap(),
            ),
            1,
            None,
        );
        let accepted_id = full.enqueue(tenant_a.clone()).await.unwrap();
        assert_eq!(full.enqueue(tenant_a).await.unwrap(), accepted_id);

        let mut tenant_b = ScanJob::new_owned(
            "example.com:443".to_string(),
            Default::default(),
            None,
            "shared-principal".to_string(),
            "key-b".to_string(),
            Some("tenant-b".to_string()),
        );
        tenant_b.idempotency_key = Some("same-request".to_string());
        tenant_b.request_fingerprint = Some("fingerprint".to_string());
        let second_id = queue.enqueue(tenant_b).await.unwrap();
        assert_ne!(second_id, first_id);

        let persisted = queue.get_job(&second_id).await.unwrap().unwrap();
        assert_eq!(persisted.tenant_id.as_deref(), Some("tenant-b"));
    }

    #[tokio::test]
    async fn sqlite_database_queue_rejects_jobs_when_at_capacity() {
        let directory = tempfile::tempdir().unwrap();
        let pool = Arc::new(
            DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
                .await
                .unwrap(),
        );
        let queue = DatabaseJobQueue::new(pool, 1, None);
        queue
            .enqueue(ScanJob::new(
                "first.example:443".to_string(),
                Default::default(),
                None,
            ))
            .await
            .unwrap();

        let error = queue
            .enqueue(ScanJob::new(
                "second.example:443".to_string(),
                Default::default(),
                None,
            ))
            .await
            .expect_err("the configured capacity should be enforced");

        assert!(matches!(error, crate::TlsError::Other(message) if message == "Job queue is full"));
    }

    /// Two requests with the same Idempotency-Key racing past the lookup:
    /// the loser's insert hits the unique index. It must answer with the
    /// winner's job (or a conflict for a different request), not fail as a
    /// backend error (503).
    /// Submits many distinct jobs at once to a queue with room for three.
    async fn assert_concurrent_enqueues_respect_capacity(queue: Arc<DatabaseJobQueue>) {
        const SUBMITS: usize = 24;
        assert_eq!(queue.queue_length().await.unwrap(), 0);
        let barrier = Arc::new(tokio::sync::Barrier::new(SUBMITS));
        let tasks = (0..SUBMITS)
            .map(|index| {
                let queue = Arc::clone(&queue);
                let barrier = Arc::clone(&barrier);
                tokio::spawn(async move {
                    barrier.wait().await;
                    queue
                        .enqueue(ScanJob::new(
                            format!("race-{index}.example:443"),
                            Default::default(),
                            None,
                        ))
                        .await
                })
            })
            .collect::<Vec<_>>();
        let mut accepted = 0;
        for task in tasks {
            match task.await.expect("enqueue task should not panic") {
                Ok(_) => accepted += 1,
                Err(error) => assert_eq!(error.to_string(), "Job queue is full"),
            }
        }
        assert_eq!(accepted, 3);
        assert_eq!(queue.active_jobs_count().await.unwrap(), 3);
    }

    /// Queues of separate processes (`--serve` and `--worker`) that first touch
    /// one database together must all create or upgrade the table.
    async fn assert_concurrent_schema_setup_succeeds(pools: Vec<DatabasePool>) {
        let queues = pools
            .into_iter()
            .map(|pool| DatabaseJobQueue::new(Arc::new(pool), 10, None))
            .collect::<Vec<_>>();
        let results =
            futures::future::join_all(queues.iter().map(|queue| queue.queue_length())).await;
        for queue in &queues {
            queue.pool.close().await;
        }
        for result in results {
            assert_eq!(
                result.expect("every concurrent schema setup should succeed"),
                0
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn sqlite_concurrent_schema_upgrades_of_a_legacy_table_all_succeed() {
        for _ in 0..3 {
            let directory = tempfile::tempdir().unwrap();
            let config = DatabaseConfig::sqlite(directory.path().join("jobs.db"));
            let DatabasePool::Sqlite(legacy) = DatabasePool::new(&config).await.unwrap() else {
                unreachable!("test config creates a SQLite pool")
            };
            sqlx::query(
                "CREATE TABLE cipherrun_jobs (id TEXT PRIMARY KEY, status TEXT NOT NULL, \
                 queued_at TIMESTAMP NOT NULL, job_json TEXT NOT NULL, \
                 principal_id TEXT NOT NULL DEFAULT '', idempotency_key TEXT, \
                 request_fingerprint TEXT, lease_until TIMESTAMP, \
                 attempts INTEGER NOT NULL DEFAULT 0)",
            )
            .execute(&legacy)
            .await
            .unwrap();
            legacy.close().await;
            let mut pools = Vec::new();
            for _ in 0..6 {
                pools.push(DatabasePool::new(&config).await.unwrap());
            }
            assert_concurrent_schema_setup_succeeds(pools).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    #[cfg(feature = "db-postgres")]
    async fn postgres_concurrent_schema_setup_on_a_fresh_schema_all_succeed() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let options = PgConnectOptions::from_str(&url).expect("test URL should be valid");
        let admin = PgPoolOptions::new()
            .connect_with(options.clone())
            .await
            .expect("test PostgreSQL should accept connections");
        for _ in 0..3 {
            let schema = format!("cipherrun_test_{}", uuid::Uuid::new_v4().simple());
            sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
                .execute(&admin)
                .await
                .expect("isolated job queue schema should be created");
            let mut pools = Vec::new();
            for _ in 0..6 {
                let pool = PgPoolOptions::new()
                    .max_connections(2)
                    .connect_with(options.clone().options([("search_path", schema.as_str())]))
                    .await
                    .expect("isolated job queue schema should accept connections");
                pools.push(DatabasePool::Postgres(pool));
            }
            assert_concurrent_schema_setup_succeeds(pools).await;
            sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
                .execute(&admin)
                .await
                .expect("isolated job queue schema should be removed");
        }
        admin.close().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn sqlite_concurrent_enqueues_never_exceed_capacity() {
        let directory = tempfile::tempdir().unwrap();
        let pool = Arc::new(
            DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
                .await
                .unwrap(),
        );
        assert_concurrent_enqueues_respect_capacity(DatabaseJobQueue::new(pool, 3, None)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    #[cfg(feature = "db-postgres")]
    async fn postgres_concurrent_enqueues_never_exceed_capacity() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let options = PgConnectOptions::from_str(&url).expect("test URL should be valid");
        let admin = PgPoolOptions::new()
            .connect_with(options.clone())
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!("cipherrun_test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .expect("isolated job queue schema should be created");
        let pool = PgPoolOptions::new()
            .max_connections(16)
            .connect_with(options.options([("search_path", schema.as_str())]))
            .await
            .expect("isolated job queue schema should accept connections");
        assert_concurrent_enqueues_respect_capacity(DatabaseJobQueue::new(
            Arc::new(DatabasePool::Postgres(pool.clone())),
            3,
            None,
        ))
        .await;

        pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await
            .expect("isolated job queue schema should be removed");
        admin.close().await;
    }

    #[tokio::test]
    async fn sqlite_concurrent_idempotent_enqueue_returns_the_winning_job() {
        let directory = tempfile::tempdir().unwrap();
        let pool = Arc::new(
            DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
                .await
                .unwrap(),
        );
        let queue = DatabaseJobQueue::new(pool.clone(), 10, None);
        queue.queue_length().await.unwrap();
        let DatabasePool::Sqlite(sqlite) = pool.as_ref() else {
            unreachable!("test config creates a SQLite pool")
        };

        for (fingerprint, same_request) in [("same-request", true), ("other-request", false)] {
            let key = format!("race-{fingerprint}");
            let mut winner = ScanJob::new("race.example:443".to_string(), Default::default(), None);
            winner.idempotency_key = Some(key.clone());
            winner.request_fingerprint = Some(fingerprint.to_string());
            let mut loser = ScanJob::new("race.example:443".to_string(), Default::default(), None);
            loser.idempotency_key = Some(key);
            loser.request_fingerprint = Some("same-request".to_string());
            // The winning request commits between the loser's lookup and insert.
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "CREATE TRIGGER winner_{} BEFORE INSERT ON cipherrun_jobs \
                 WHEN NEW.id = '{}' BEGIN \
                 INSERT INTO cipherrun_jobs (id,status,queued_at,job_json,principal_id,tenant_id,idempotency_key,request_fingerprint,attempts) \
                 VALUES ('{}','queued',NEW.queued_at,'{}',NEW.principal_id,NEW.tenant_id,NEW.idempotency_key,'{}',0); END",
                fingerprint.replace('-', "_"),
                loser.id,
                winner.id,
                serde_json::to_string(&winner).unwrap(),
                fingerprint
            )))
            .execute(sqlite)
            .await
            .unwrap();

            let result = queue.enqueue(loser).await;
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "DROP TRIGGER winner_{}",
                fingerprint.replace('-', "_")
            )))
            .execute(sqlite)
            .await
            .unwrap();
            if same_request {
                assert_eq!(result.unwrap(), winner.id);
            } else {
                assert!(matches!(
                    result,
                    Err(crate::TlsError::InvalidInput { message })
                        if message.contains("different scan request")
                ));
            }
        }
        assert_eq!(queue.queue_length().await.unwrap(), 2);

        // Without an idempotency key, a duplicate job ID is still an error.
        let plain = ScanJob::new("plain.example:443".to_string(), Default::default(), None);
        queue.enqueue(plain.clone()).await.unwrap();
        assert!(matches!(
            queue.enqueue(plain).await,
            Err(crate::TlsError::Other(message)) if message.starts_with("Job already exists")
        ));
    }

    #[tokio::test]
    async fn sqlite_retry_requeues_then_dead_letters_at_attempt_limit() {
        let directory = tempfile::tempdir().unwrap();
        let pool = Arc::new(
            DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
                .await
                .unwrap(),
        );
        let queue = DatabaseJobQueue::new(pool.clone(), 10, None);
        let id = queue
            .enqueue(ScanJob::new(
                "retry.example:443".to_string(),
                Default::default(),
                None,
            ))
            .await
            .unwrap();

        let first_attempt = queue.dequeue().await.unwrap().unwrap();
        assert_eq!(first_attempt.attempts, 1);
        let now = Utc::now();
        assert_eq!(
            queue
                .retry_or_dead_letter(&first_attempt, "temporary", 2, now)
                .await
                .unwrap(),
            super::super::RetryDisposition::Requeued { retry_at: now }
        );
        let requeued = queue.get_job(&id).await.unwrap().unwrap();
        assert_eq!(requeued.status, ScanStatus::Queued);
        assert_eq!(requeued.error.as_deref(), Some("temporary"));
        assert!(!requeued.dead_letter);

        let second_attempt = queue.dequeue().await.unwrap().unwrap();
        assert_eq!(second_attempt.attempts, 2);
        assert_eq!(
            queue
                .retry_or_dead_letter(&second_attempt, "permanent", 2, Utc::now())
                .await
                .unwrap(),
            super::super::RetryDisposition::DeadLettered
        );
        let dead_lettered = queue.get_job(&id).await.unwrap().unwrap();
        assert_eq!(dead_lettered.status, ScanStatus::Failed);
        assert_eq!(dead_lettered.error.as_deref(), Some("permanent"));
        assert!(dead_lettered.dead_letter);
        if let DatabasePool::Sqlite(pool) = pool.as_ref() {
            let status: String =
                sqlx::query_scalar("SELECT status FROM cipherrun_jobs WHERE id = ?")
                    .bind(&id)
                    .fetch_one(pool)
                    .await
                    .unwrap();
            assert_eq!(status, "dead_letter");
        }
    }

    #[tokio::test]
    async fn sqlite_queue_preserves_cancellation_and_handles_missing_leases_and_retries() {
        let directory = tempfile::tempdir().unwrap();
        let pool = Arc::new(
            DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
                .await
                .unwrap(),
        );
        let queue = DatabaseJobQueue::new(pool, 10, None);
        let job = ScanJob::new("cancel.example:443".to_string(), Default::default(), None);
        let id = queue.enqueue(job.clone()).await.unwrap();

        assert!(queue.cancel_job(&id).await.unwrap());
        assert!(!queue.cancel_job(&id).await.unwrap());
        let mut completed = job;
        completed.mark_completed(Default::default());
        assert_eq!(
            queue
                .update_job_preserving_cancelled(&completed)
                .await
                .unwrap(),
            crate::api::jobs::JobUpdate::Cancelled
        );
        assert_eq!(
            queue.get_job(&id).await.unwrap().unwrap().status,
            ScanStatus::Cancelled
        );
        if let DatabasePool::Sqlite(pool) = queue.pool.as_ref() {
            let status: String =
                sqlx::query_scalar("SELECT status FROM cipherrun_jobs WHERE id = ?")
                    .bind(&id)
                    .fetch_one(pool)
                    .await
                    .unwrap();
            assert_eq!(status, status_name(ScanStatus::Cancelled));
        }

        let missing_job = ScanJob::new(
            "missing-job.example:443".to_string(),
            Default::default(),
            None,
        );
        assert!(
            !queue
                .renew_lease(&missing_job)
                .await
                .expect("missing leases should be reported as not renewed")
        );
        for max_attempts in [3, 0] {
            assert_eq!(
                queue
                    .retry_or_dead_letter(&completed, "connection reset", max_attempts, Utc::now())
                    .await
                    .unwrap(),
                super::super::RetryDisposition::Cancelled,
                "a cancelled job must stay cancelled, not be requeued or failed"
            );
            let stored = queue.get_job(&id).await.unwrap().unwrap();
            assert_eq!(stored.status, ScanStatus::Cancelled);
            assert!(!stored.dead_letter);
        }
        assert!(queue.dequeue().await.unwrap().is_none());
        let missing = ScanJob::new("missing.example:443".to_string(), Default::default(), None);
        assert!(
            queue
                .retry_or_dead_letter(&missing, "missing", 3, Utc::now())
                .await
                .is_err()
        );
        assert_eq!(queue.prune_expired().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn sqlite_database_queue_reports_missing_and_malformed_jobs() {
        let directory = tempfile::tempdir().unwrap();
        let pool = Arc::new(
            DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
                .await
                .unwrap(),
        );
        let queue = DatabaseJobQueue::new(pool.clone(), 10, None);

        assert!(queue.get_job("missing").await.unwrap().is_none());
        let id = queue
            .enqueue(ScanJob::new(
                "example.com:443".to_string(),
                Default::default(),
                None,
            ))
            .await
            .unwrap();
        if let DatabasePool::Sqlite(pool) = pool.as_ref() {
            sqlx::query("UPDATE cipherrun_jobs SET job_json = 'not-json' WHERE id = ?")
                .bind(&id)
                .execute(pool)
                .await
                .unwrap();
        }

        let error = queue
            .get_job(&id)
            .await
            .expect_err("malformed persisted jobs should be diagnosed");
        assert!(matches!(
            &error,
            crate::TlsError::UnreadableStoredJob { id: job_id, category: "syntax" } if *job_id == id
        ));
        assert_eq!(error.observability_code(), "unreadable_stored_job");
        assert!(
            queue.list_jobs().await.unwrap().is_empty(),
            "listing leaves the malformed job out instead of failing"
        );
    }

    #[tokio::test]
    async fn sqlite_claim_dead_letters_unreadable_queued_jobs_once() {
        use std::io::Write;
        use std::sync::Mutex as StdMutex;
        use tracing::instrument::WithSubscriber;

        #[derive(Clone)]
        struct CapturedWriter(Arc<StdMutex<Vec<u8>>>);

        impl Write for CapturedWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let directory = tempfile::tempdir().unwrap();
        let pool = Arc::new(
            DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
                .await
                .unwrap(),
        );
        let queue = DatabaseJobQueue::new(pool.clone(), 10, None);
        let id = queue
            .enqueue(ScanJob::new(
                "corrupt.example:443".to_string(),
                Default::default(),
                None,
            ))
            .await
            .unwrap();
        let healthy = queue
            .enqueue(ScanJob::new(
                "healthy.example:443".to_string(),
                Default::default(),
                None,
            ))
            .await
            .unwrap();
        let DatabasePool::Sqlite(sqlite) = pool.as_ref() else {
            unreachable!("test config creates a SQLite pool")
        };
        sqlx::query(
            "UPDATE cipherrun_jobs SET job_json = '{\"private payload detail\": [' WHERE id = ?",
        )
        .bind(&id)
        .execute(sqlite)
        .await
        .unwrap();
        let output = Arc::new(StdMutex::new(Vec::new()));
        let writer = CapturedWriter(output.clone());
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || writer.clone())
            .finish();

        async {
            // The damaged record is found when a claim reaches it.
            assert_eq!(queue.queue_length().await.unwrap(), 2);
            let claimed = queue.dequeue().await.unwrap().expect("healthy job runs");
            assert_eq!(claimed.id, healthy);
            assert!(queue.dequeue().await.unwrap().is_none());
        }
        .with_subscriber(crate::test_tracing::dispatch(subscriber))
        .await;

        let status: String = sqlx::query_scalar("SELECT status FROM cipherrun_jobs WHERE id = ?")
            .bind(&id)
            .fetch_one(sqlite)
            .await
            .unwrap();
        assert_eq!(status, "dead_letter");
        assert_eq!(queue.active_jobs_count().await.unwrap(), 1);
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|event| event["fields"]["event_name"] == "scan_jobs.database.unreadable_job")
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 1, "{output}");
        assert_eq!(events[0]["level"], "ERROR");
        assert_eq!(events[0]["fields"]["job_id"], id);
        assert_eq!(events[0]["fields"]["error_category"], "eof");
        assert_eq!(events[0]["fields"]["outcome"], "dead_lettered");
        assert!(!output.contains("private payload detail"));
        let error = queue
            .get_job(&id)
            .await
            .expect_err("the damaged job should still report its parse error on direct access");
        assert!(matches!(
            error,
            crate::TlsError::UnreadableStoredJob {
                category: "eof",
                ..
            }
        ));
    }

    #[test]
    fn json_error_category_names_every_decoding_failure_class() {
        struct FailingReader;

        impl std::io::Read for FailingReader {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("private reader detail"))
            }
        }

        let io = serde_json::from_reader::<_, ScanJob>(FailingReader).unwrap_err();
        let syntax = serde_json::from_str::<ScanJob>("not-json").unwrap_err();
        let data = serde_json::from_str::<ScanJob>("{}").unwrap_err();
        let eof = serde_json::from_str::<ScanJob>("{").unwrap_err();
        assert_eq!(
            [&io, &syntax, &data, &eof].map(json_error_category),
            ["io", "syntax", "data", "eof"]
        );
    }

    #[tokio::test]
    async fn sqlite_prune_expired_removes_only_terminal_jobs_past_retention() {
        let directory = tempfile::tempdir().unwrap();
        let pool = Arc::new(
            DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
                .await
                .unwrap(),
        );
        let queue = DatabaseJobQueue::new(pool, 10, Some(Duration::days(1)));
        let mut expired = ScanJob::new("expired.example:443".to_string(), Default::default(), None);
        expired.mark_completed(Default::default());
        expired.completed_at = Some(Utc::now() - Duration::days(2));
        let expired_id = queue.enqueue(expired).await.unwrap();
        let current = ScanJob::new("current.example:443".to_string(), Default::default(), None);
        let current_id = queue.enqueue(current).await.unwrap();

        assert_eq!(queue.prune_expired().await.unwrap(), 1);
        assert!(queue.get_job(&expired_id).await.unwrap().is_none());
        assert!(queue.get_job(&current_id).await.unwrap().is_some());
    }

    /// Every queue call used to re-run `ALTER TABLE ... ADD COLUMN IF NOT
    /// EXISTS`, which waits for an ACCESS EXCLUSIVE lock even when the column
    /// exists: one open transaction that had read the table (pg_dump, a
    /// long query on another node) froze every queue operation.
    #[tokio::test]
    #[cfg(feature = "db-postgres")]
    async fn postgres_queue_operations_do_not_wait_for_open_readers_of_the_table() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let options = PgConnectOptions::from_str(&url).expect("test URL should be valid");
        let admin = PgPoolOptions::new()
            .connect_with(options.clone())
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!("cipherrun_test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .expect("isolated job queue schema should be created");
        let pool = PgPoolOptions::new()
            .connect_with(options.options([("search_path", schema.as_str())]))
            .await
            .expect("isolated job queue schema should accept connections");
        let queue = DatabaseJobQueue::new(Arc::new(DatabasePool::Postgres(pool.clone())), 10, None);
        let id = queue
            .enqueue(ScanJob::new(
                "reader.test:443".to_string(),
                Default::default(),
                None,
            ))
            .await
            .unwrap();

        let mut reader = pool.begin().await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM {TABLE}")))
            .execute(&mut *reader)
            .await
            .unwrap();
        let job = tokio::time::timeout(std::time::Duration::from_secs(5), queue.get_job(&id))
            .await
            .expect("a queue read must not wait for another transaction's table lock")
            .unwrap();
        assert!(job.is_some());
        reader.rollback().await.unwrap();

        pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await
            .expect("isolated job queue schema should be removed");
        admin.close().await;
    }

    #[tokio::test]
    #[cfg(feature = "db-postgres")]
    async fn postgres_queue_recovers_expired_leases_and_persisted_job_state() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let options = PgConnectOptions::from_str(&url).expect("test URL should be valid");
        let admin = PgPoolOptions::new()
            .connect_with(options.clone())
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!("cipherrun_test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .expect("isolated job queue schema should be created");
        let pool = PgPoolOptions::new()
            .connect_with(options.options([("search_path", schema.as_str())]))
            .await
            .expect("isolated job queue schema should accept connections");
        let database_pool = Arc::new(DatabasePool::Postgres(pool.clone()));
        let queue = DatabaseJobQueue::new(database_pool, 10, None);

        let mut job = ScanJob::new(
            "postgres-recovery.test:443".to_string(),
            Default::default(),
            None,
        );
        job.idempotency_key = Some("recover-expired-lease".to_string());
        job.request_fingerprint = Some("same-scan-request".to_string());
        let id = queue.enqueue(job.clone()).await.unwrap();
        assert_eq!(queue.enqueue(job.clone()).await.unwrap(), id);
        let mut conflicting = job;
        conflicting.request_fingerprint = Some("different-scan-request".to_string());
        assert!(matches!(
            queue.enqueue(conflicting).await,
            Err(crate::TlsError::InvalidInput { .. })
        ));

        let claimed = queue.dequeue().await.unwrap().unwrap();
        assert_eq!(claimed.status, ScanStatus::Running);
        assert!(queue.renew_lease(&claimed).await.unwrap());
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE {TABLE} SET lease_until = $1 WHERE id = $2"
        )))
        .bind(Utc::now() - Duration::seconds(LEASE_SECONDS + 1))
        .bind(&id)
        .execute(&pool)
        .await
        .unwrap();

        queue.recover_expired_leases().await.unwrap();
        let recovered = queue.get_job(&id).await.unwrap().unwrap();
        assert_eq!(recovered.status, ScanStatus::Queued);
        assert!(recovered.started_at.is_none());
        let (status, json): (String, String) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT status, job_json FROM {TABLE} WHERE id = $1"
        )))
        .bind(&id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let persisted: ScanJob = serde_json::from_str(&json).unwrap();
        assert_eq!(status, "queued");
        assert_eq!(persisted.status, ScanStatus::Queued);
        assert!(!queue.renew_lease(&claimed).await.unwrap());
        assert!(queue.cancel_job(&id).await.unwrap());
        assert_eq!(
            queue
                .update_job_preserving_cancelled(&recovered)
                .await
                .unwrap(),
            crate::api::jobs::JobUpdate::Cancelled
        );
        for max_attempts in [3, 0] {
            assert_eq!(
                queue
                    .retry_or_dead_letter(&recovered, "connection reset", max_attempts, Utc::now())
                    .await
                    .unwrap(),
                super::super::RetryDisposition::Cancelled
            );
        }
        assert_eq!(
            queue.get_job(&id).await.unwrap().unwrap().status,
            ScanStatus::Cancelled
        );
        assert!(queue.dequeue().await.unwrap().is_none());

        pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await
            .expect("isolated job queue schema should be removed");
        admin.close().await;
    }

    async fn execute_test_sql(queue: &DatabaseJobQueue, sql: &str, id: &str) {
        let sql = sql.replace("$id", &placeholder(queue.pool.as_ref(), 1));
        match queue.pool.as_ref() {
            DatabasePool::Sqlite(pool) => sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(id)
                .execute(pool)
                .await
                .map(|_| ()),
            DatabasePool::Postgres(pool) => sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(id)
                .execute(pool)
                .await
                .map(|_| ()),
        }
        .expect("test SQL should run");
    }

    async fn enqueue_finished(queue: &DatabaseJobQueue, host: &str, age: Duration) -> String {
        let mut job = ScanJob::new(format!("{host}:443"), Default::default(), None);
        job.mark_completed(Default::default());
        job.completed_at = Some(Utc::now() - age);
        queue.enqueue(job).await.unwrap()
    }

    const CORRUPT_JSON: &str =
        "UPDATE cipherrun_jobs SET job_json = '{\"private payload detail\": [' WHERE id = $id";

    /// One record whose stored job cannot be decoded, in any status, used to
    /// make the whole job list fail and, through it, stop retention forever.
    async fn assert_unreadable_rows_do_not_block_listing_or_retention(queue: &DatabaseJobQueue) {
        use std::io::Write;
        use std::sync::Mutex as StdMutex;
        use tracing::instrument::WithSubscriber;

        #[derive(Clone)]
        struct CapturedWriter(Arc<StdMutex<Vec<u8>>>);

        impl Write for CapturedWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let recent = enqueue_finished(queue, "recent", Duration::hours(1)).await;
        let expired = enqueue_finished(queue, "expired", Duration::days(2)).await;
        let corrupt_expired = enqueue_finished(queue, "corrupt-expired", Duration::days(2)).await;
        let corrupt_recent = enqueue_finished(queue, "corrupt-recent", Duration::hours(1)).await;
        // A row from before the completed_at column: retention uses its queue time.
        let legacy = enqueue_finished(queue, "legacy", Duration::days(2)).await;
        let legacy_sql = format!(
            "UPDATE cipherrun_jobs SET completed_at = NULL, queued_at = {} WHERE id = $id",
            match queue.pool.as_ref() {
                DatabasePool::Sqlite(_) => "datetime('now', '-3 days')",
                DatabasePool::Postgres(_) => "now() - interval '3 days'",
            }
        );
        execute_test_sql(queue, &legacy_sql, &legacy).await;
        execute_test_sql(queue, CORRUPT_JSON, &legacy).await;
        // A long-queued job dead-lettered as unreadable now is kept for the
        // retention period from that moment, not from its queue time.
        let dead_letter = queue
            .enqueue(ScanJob::new(
                "dead-letter.example:443".to_string(),
                Default::default(),
                None,
            ))
            .await
            .unwrap();
        execute_test_sql(
            queue,
            &legacy_sql.replace("completed_at = NULL, ", ""),
            &dead_letter,
        )
        .await;
        execute_test_sql(queue, CORRUPT_JSON, &dead_letter).await;
        execute_test_sql(queue, CORRUPT_JSON, &corrupt_expired).await;
        execute_test_sql(queue, CORRUPT_JSON, &corrupt_recent).await;

        let output = Arc::new(StdMutex::new(Vec::new()));
        let writer = CapturedWriter(output.clone());
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || writer.clone())
            .finish();
        let listed = async { queue.list_jobs().await }
            .with_subscriber(crate::test_tracing::dispatch(subscriber))
            .await
            .expect("unreadable rows must not fail the whole list");
        let mut listed_ids = listed.into_iter().map(|job| job.id).collect::<Vec<_>>();
        listed_ids.sort();
        let mut healthy = vec![recent.clone(), expired.clone()];
        healthy.sort();
        assert_eq!(listed_ids, healthy);

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(!output.contains("private payload detail"), "{output}");
        let mut skipped = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|event| event["fields"]["event_name"] == "scan_jobs.database.unreadable_job")
            .filter(|event| event["fields"]["outcome"] == "skipped")
            .map(|event| {
                assert_eq!(event["level"], "ERROR");
                assert_eq!(event["fields"]["error_category"], "eof");
                event["fields"]["job_id"].as_str().unwrap().to_string()
            })
            .collect::<Vec<_>>();
        skipped.sort();
        let mut corrupt = vec![
            corrupt_expired.clone(),
            corrupt_recent.clone(),
            legacy.clone(),
            dead_letter.clone(),
        ];
        corrupt.sort();
        assert_eq!(skipped, corrupt, "one event per unreadable row: {output}");

        let error = queue.get_job(&corrupt_expired).await.unwrap_err();
        assert!(matches!(
            &error,
            crate::TlsError::UnreadableStoredJob { id, category: "eof" } if *id == corrupt_expired
        ));
        assert!(!error.to_string().contains("private payload detail"));

        assert_eq!(queue.prune_expired().await.unwrap(), 3);
        let mut remaining = Vec::new();
        for id in [
            &recent,
            &expired,
            &corrupt_expired,
            &corrupt_recent,
            &legacy,
            &dead_letter,
        ] {
            if queue.job_exists(id).await.unwrap() {
                remaining.push(id.clone());
            }
        }
        assert_eq!(remaining, [recent, corrupt_recent, dead_letter]);
    }

    #[tokio::test]
    async fn sqlite_unreadable_rows_do_not_block_listing_or_retention() {
        let directory = tempfile::tempdir().unwrap();
        let pool = Arc::new(
            DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
                .await
                .unwrap(),
        );
        let queue = DatabaseJobQueue::new(pool, 20, Some(Duration::days(1)));
        assert_unreadable_rows_do_not_block_listing_or_retention(&queue).await;
    }

    /// A table created before the completed_at column gains it on first use.
    #[tokio::test]
    async fn sqlite_schema_adds_columns_missing_from_older_tables() {
        let directory = tempfile::tempdir().unwrap();
        let pool = Arc::new(
            DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
                .await
                .unwrap(),
        );
        let DatabasePool::Sqlite(sqlite) = pool.as_ref() else {
            unreachable!("test config creates a SQLite pool")
        };
        sqlx::query(
            "CREATE TABLE cipherrun_jobs (id TEXT PRIMARY KEY, status TEXT NOT NULL, \
             queued_at TIMESTAMP NOT NULL, job_json TEXT NOT NULL, \
             principal_id TEXT NOT NULL DEFAULT '', idempotency_key TEXT, \
             request_fingerprint TEXT, lease_until TIMESTAMP, \
             attempts INTEGER NOT NULL DEFAULT 0)",
        )
        .execute(sqlite)
        .await
        .unwrap();
        let queue = DatabaseJobQueue::new(pool.clone(), 10, Some(Duration::days(1)));
        let expired = enqueue_finished(&queue, "expired", Duration::days(2)).await;
        assert_eq!(queue.prune_expired().await.unwrap(), 1);
        assert!(!queue.job_exists(&expired).await.unwrap());
        super::super::queue::tests::assert_retry_waits_for_its_backoff(queue.as_ref()).await;
    }

    #[tokio::test]
    async fn sqlite_job_totals_count_stored_jobs() {
        let directory = tempfile::tempdir().unwrap();
        let pool = Arc::new(
            DatabasePool::new(&DatabaseConfig::sqlite(directory.path().join("jobs.db")))
                .await
                .unwrap(),
        );
        let queue = DatabaseJobQueue::new(pool, 10, None);
        super::super::queue::tests::assert_job_totals_count_stored_jobs(queue.as_ref()).await;
        assert!(db_total(-1).is_err());

        if let DatabasePool::Sqlite(pool) = queue.pool.as_ref() {
            pool.close().await;
        }
        assert!(queue.job_totals(None).await.is_err());
    }

    #[tokio::test]
    #[cfg(feature = "db-postgres")]
    async fn postgres_migrated_table_backs_off_retries_and_counts_totals() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let options = PgConnectOptions::from_str(&url).expect("test URL should be valid");
        let admin = PgPoolOptions::new()
            .connect_with(options.clone())
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!("cipherrun_test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .expect("isolated job queue schema should be created");
        let pool = PgPoolOptions::new()
            .connect_with(options.options([("search_path", schema.as_str())]))
            .await
            .expect("isolated job queue schema should accept connections");
        // A table from before the retry_at column gains it on first use.
        sqlx::query(
            "CREATE TABLE cipherrun_jobs (id TEXT PRIMARY KEY, status TEXT NOT NULL, \
             queued_at TIMESTAMPTZ NOT NULL, job_json TEXT NOT NULL, \
             principal_id TEXT NOT NULL DEFAULT '', tenant_id TEXT NOT NULL DEFAULT '', \
             idempotency_key TEXT, request_fingerprint TEXT, lease_until TIMESTAMPTZ, \
             attempts INTEGER NOT NULL DEFAULT 0, completed_at TIMESTAMPTZ)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let queue = DatabaseJobQueue::new(Arc::new(DatabasePool::Postgres(pool.clone())), 10, None);
        super::super::queue::tests::assert_retry_waits_for_its_backoff(queue.as_ref()).await;
        // The migrated table also gained duration_ms for the statistics.
        sqlx::query("DELETE FROM cipherrun_jobs")
            .execute(&pool)
            .await
            .unwrap();
        super::super::queue::tests::assert_job_totals_count_stored_jobs(queue.as_ref()).await;

        pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await
            .expect("isolated job queue schema should be removed");
        admin.close().await;
    }

    #[tokio::test]
    #[cfg(feature = "db-postgres")]
    async fn postgres_unreadable_rows_do_not_block_listing_or_retention() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let options = PgConnectOptions::from_str(&url).expect("test URL should be valid");
        let admin = PgPoolOptions::new()
            .connect_with(options.clone())
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!("cipherrun_test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .expect("isolated job queue schema should be created");
        let pool = PgPoolOptions::new()
            .connect_with(options.options([("search_path", schema.as_str())]))
            .await
            .expect("isolated job queue schema should accept connections");
        // A table from before the completed_at column gains it on first use.
        sqlx::query(
            "CREATE TABLE cipherrun_jobs (id TEXT PRIMARY KEY, status TEXT NOT NULL, \
             queued_at TIMESTAMPTZ NOT NULL, job_json TEXT NOT NULL, \
             principal_id TEXT NOT NULL DEFAULT '', idempotency_key TEXT, \
             request_fingerprint TEXT, lease_until TIMESTAMPTZ, \
             attempts INTEGER NOT NULL DEFAULT 0)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let queue = DatabaseJobQueue::new(
            Arc::new(DatabasePool::Postgres(pool.clone())),
            20,
            Some(Duration::days(1)),
        );
        assert_unreadable_rows_do_not_block_listing_or_retention(&queue).await;

        pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await
            .expect("isolated job queue schema should be removed");
        admin.close().await;
    }
}
