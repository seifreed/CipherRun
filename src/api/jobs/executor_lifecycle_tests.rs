//! Shutdown grace period and per-scan deadline of the scan executor.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::AsyncReadExt;

#[derive(Clone)]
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

fn capture() -> (CapturedOutput, tracing::Dispatch) {
    let output = CapturedOutput(Arc::new(std::sync::Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(output.clone())
        .finish();
    (output, crate::test_tracing::dispatch(subscriber))
}

fn events(output: &CapturedOutput) -> Vec<serde_json::Value> {
    String::from_utf8(output.0.lock().unwrap().clone())
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn event<'a>(events: &'a [serde_json::Value], name: &str) -> &'a serde_json::Value {
    events
        .iter()
        .find(|event| event["fields"]["event_name"] == name)
        .unwrap_or_else(|| panic!("missing {name} event in {events:?}"))
}

/// A server that accepts connections and never answers, like a stalled
/// target. It counts accepted connections and reports each one the client
/// closes.
struct StalledServer {
    address: std::net::SocketAddr,
    accepted: Arc<AtomicUsize>,
    closed: tokio::sync::mpsc::UnboundedReceiver<()>,
}

async fn stalled_server() -> StalledServer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let (closed_tx, closed) = tokio::sync::mpsc::unbounded_channel();
    let counter = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            let closed_tx = closed_tx.clone();
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                while matches!(stream.read(&mut buffer).await, Ok(read) if read > 0) {}
                let _ = closed_tx.send(());
            });
        }
    });
    StalledServer {
        address,
        accepted,
        closed,
    }
}

impl StalledServer {
    async fn wait_for_connections(&self, count: usize) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while self.accepted.load(Ordering::SeqCst) < count {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the scan should connect to the stalled server");
    }

    /// Every accepted connection is closed by the client, i.e. the stopped
    /// scan dropped its sockets.
    async fn expect_all_closed(&mut self) {
        let accepted = self.accepted.load(Ordering::SeqCst);
        for _ in 0..accepted {
            tokio::time::timeout(Duration::from_secs(5), self.closed.recv())
                .await
                .expect("a stopped scan must close its connections")
                .unwrap();
        }
    }
}

/// A scan that connects to the target and waits for an answer that never
/// comes.
struct HangingScanSession {
    address: std::net::SocketAddr,
}

#[async_trait::async_trait]
impl ScanSession for HangingScanSession {
    async fn initialize(&self) -> Result<()> {
        Ok(())
    }

    async fn run(&self) -> Result<ScanResults> {
        let mut stream = tokio::net::TcpStream::connect(self.address).await?;
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await?;
        Err(TlsError::Other("the stalled server answered".to_string()))
    }
}

struct HangingScanSessionFactory {
    address: std::net::SocketAddr,
}

impl ScanSessionFactory for HangingScanSessionFactory {
    fn create(&self, _request: ScanRequest) -> Result<Box<dyn ScanSession>> {
        Ok(Box::new(HangingScanSession {
            address: self.address,
        }))
    }
}

/// A scan that finishes once released.
struct GatedScanSession {
    started: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

#[async_trait::async_trait]
impl ScanSession for GatedScanSession {
    async fn initialize(&self) -> Result<()> {
        Ok(())
    }

    async fn run(&self) -> Result<ScanResults> {
        self.started.notify_one();
        self.release.notified().await;
        Ok(ScanResults::default())
    }
}

struct GatedScanSessionFactory {
    started: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

impl ScanSessionFactory for GatedScanSessionFactory {
    fn create(&self, _request: ScanRequest) -> Result<Box<dyn ScanSession>> {
        Ok(Box::new(GatedScanSession {
            started: Arc::clone(&self.started),
            release: Arc::clone(&self.release),
        }))
    }
}

/// A queue whose backend is gone.
struct RejectingQueue;

fn unavailable<T>() -> Result<T> {
    Err(TlsError::DatabaseError("queue unavailable".to_string()))
}

#[async_trait::async_trait]
impl JobQueue for RejectingQueue {
    async fn enqueue(&self, _job: ScanJob) -> Result<String> {
        unavailable()
    }
    async fn dequeue(&self) -> Result<Option<ScanJob>> {
        unavailable()
    }
    async fn get_job(&self, _id: &str) -> Result<Option<ScanJob>> {
        unavailable()
    }
    async fn update_job(&self, _job: &ScanJob) -> Result<()> {
        unavailable()
    }
    async fn update_job_preserving_cancelled(&self, _job: &ScanJob) -> Result<JobUpdate> {
        unavailable()
    }
    async fn cancel_job(&self, _id: &str) -> Result<bool> {
        unavailable()
    }
    async fn queue_length(&self) -> Result<usize> {
        unavailable()
    }
    async fn list_jobs(&self) -> Result<Vec<ScanJob>> {
        unavailable()
    }
    async fn active_jobs_count(&self) -> Result<usize> {
        unavailable()
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// SIGTERM used to wait for running scans with no deadline, so a hung scan
/// kept the worker alive until the supervisor killed it and its job stayed
/// running until the one-hour lease expired. Now shutdown cancels it after
/// the grace period and returns the job to the queue without spending an
/// attempt.
#[test]
fn shutdown_grace_cancels_a_hung_scan_and_returns_its_job_to_the_queue() {
    let directory = tempfile::tempdir().unwrap();
    let (output, dispatch) = capture();
    crate::test_tracing::with_dispatch(&dispatch, || {
        runtime().block_on(async {
            let pool = Arc::new(
                crate::db::DatabasePool::new(&crate::db::DatabaseConfig::sqlite(
                    directory.path().join("jobs.db"),
                ))
                .await
                .unwrap(),
            );
            crate::db::run_migrations(pool.as_ref()).await.unwrap();
            let queues: [Arc<dyn JobQueue>; 2] = [
                Arc::new(crate::api::jobs::InMemoryJobQueue::new(10)),
                crate::api::jobs::DatabaseJobQueue::new(pool, 10, None),
            ];
            for queue in queues {
                let mut server = stalled_server().await;
                let job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
                let id = queue.enqueue(job).await.unwrap();
                let mut executor = ScanExecutor::new(queue.clone(), 1)
                    .with_shutdown_grace(Duration::from_millis(300));
                executor.scan_factory = Arc::new(HangingScanSessionFactory {
                    address: server.address,
                });
                let executor = Arc::new(executor);
                let mut progress = executor.subscribe_progress();
                let worker = tokio::spawn(Arc::clone(&executor).start());
                server.wait_for_connections(1).await;

                let stopping = Instant::now();
                executor.shutdown().await.unwrap();
                tokio::time::timeout(Duration::from_secs(5), worker)
                    .await
                    .expect("shutdown must finish once the grace period ends")
                    .unwrap()
                    .unwrap();
                assert!(stopping.elapsed() >= Duration::from_millis(300));
                server.expect_all_closed().await;

                let stored = queue.get_job(&id).await.unwrap().unwrap();
                assert_eq!(stored.status, ScanStatus::Queued);
                assert_eq!(stored.attempts, 0, "a released attempt is not spent");
                let requeued = std::iter::from_fn(|| progress.try_recv().ok())
                    .any(|message| message.scan_id == id && message.stage == "requeued");
                assert!(requeued, "progress subscribers learn the job went back");
                let again = queue.dequeue().await.unwrap().expect("the job runs again");
                assert_eq!((again.id.as_str(), again.attempts), (id.as_str(), 1));
            }
        });
    });

    let events = events(&output);
    let expired = event(&events, "scan_executor.grace_period_expired");
    assert_eq!(expired["level"], "WARN");
    assert_eq!(expired["fields"]["grace_ms"], 300);
    assert_eq!(expired["fields"]["active_jobs"], 1);
    let released = event(&events, "scan_job.released_on_shutdown");
    assert_eq!(released["level"], "WARN");
    assert_eq!(released["fields"]["outcome"], "requeued");
    assert_eq!(
        event(&events, "scan_executor.draining")["fields"]["grace_ms"],
        300
    );
}

/// A scan that finishes inside the grace period is not released.
#[tokio::test]
async fn scans_finishing_within_the_grace_period_complete() {
    let queue: Arc<dyn JobQueue> = Arc::new(crate::api::jobs::InMemoryJobQueue::new(10));
    let release = Arc::new(tokio::sync::Notify::new());
    let started = Arc::new(tokio::sync::Notify::new());
    let mut executor =
        ScanExecutor::new(queue.clone(), 1).with_shutdown_grace(Duration::from_secs(30));
    executor.scan_factory = Arc::new(GatedScanSessionFactory {
        started: Arc::clone(&started),
        release: Arc::clone(&release),
    });
    let executor = Arc::new(executor);
    let id = queue
        .enqueue(ScanJob::new(
            "example.com:443".to_string(),
            ScanOptions::full(),
            None,
        ))
        .await
        .unwrap();
    let worker = tokio::spawn(Arc::clone(&executor).start());
    started.notified().await;

    executor.shutdown().await.unwrap();
    release.notify_one();
    tokio::time::timeout(Duration::from_secs(5), worker)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    let stored = queue.get_job(&id).await.unwrap().unwrap();
    assert_eq!(stored.status, ScanStatus::Completed);
}

/// A shutdown release whose requeue fails is logged, not lost silently.
#[tokio::test]
async fn release_logs_a_failed_requeue() {
    let (output, dispatch) = capture();
    let executor = ScanExecutor::new(Arc::new(crate::api::jobs::InMemoryJobQueue::new(1)), 1);
    let queue = RejectingQueue;
    let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::full(), None);
    job.mark_started();

    let _guard = crate::test_tracing::set_dispatch(&dispatch);
    executor.release_running_job(&queue, job).await;

    let events = events(&output);
    let failed = event(&events, "scan_job.requeue_failed");
    assert_eq!(failed["level"], "ERROR");
    assert_eq!(failed["fields"]["error_type"], "queue");
}

/// A scan with no deadline ran as long as its target kept it waiting. The
/// maximum scan duration now cancels it and fails the attempt with a
/// timeout, which is transient: retried, then dead-lettered.
#[test]
fn scans_exceeding_the_maximum_duration_fail_with_a_timeout() {
    let (output, dispatch) = capture();
    crate::test_tracing::with_dispatch(&dispatch, || {
        runtime().block_on(async {
            let mut server = stalled_server().await;
            let queue: Arc<dyn JobQueue> = Arc::new(crate::api::jobs::InMemoryJobQueue::new(10));
            let id = queue
                .enqueue(ScanJob::new(
                    "example.com:443".to_string(),
                    ScanOptions::full(),
                    None,
                ))
                .await
                .unwrap();
            let mut executor = ScanExecutor::new(queue.clone(), 1)
                .with_max_scan_duration(Duration::from_millis(200))
                .with_retry_backoff(Duration::from_millis(50));
            executor.scan_factory = Arc::new(HangingScanSessionFactory {
                address: server.address,
            });
            let executor = Arc::new(executor);
            let worker = tokio::spawn(Arc::clone(&executor).start());

            let stored = tokio::time::timeout(Duration::from_secs(20), async {
                loop {
                    let stored = queue.get_job(&id).await.unwrap().unwrap();
                    if stored.status == ScanStatus::Failed {
                        break stored;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("the deadline must end every attempt");
            executor.shutdown().await.unwrap();
            worker.await.unwrap().unwrap();

            assert!(stored.dead_letter);
            assert_eq!(stored.attempts, MAX_SCAN_ATTEMPTS);
            assert_eq!(
                stored.error.as_deref(),
                Some("Operation timed out after 200ms")
            );
            assert_eq!(
                server.accepted.load(Ordering::SeqCst),
                MAX_SCAN_ATTEMPTS as usize
            );
            server.expect_all_closed().await;
        });
    });

    let events = events(&output);
    let exceeded = event(&events, "scan_job.deadline_exceeded");
    assert_eq!(exceeded["level"], "WARN");
    assert_eq!(exceeded["fields"]["max_scan_duration_ms"], 200);
    assert_eq!(exceeded["fields"]["error_code"], "timeout");
    let retried = event(&events, "scan_job.retry.scheduled");
    assert_eq!(retried["fields"]["error_code"], "timeout");
    assert_eq!(
        event(&events, "scan_job.dead_lettered")["fields"]["error_code"],
        "timeout"
    );
}

/// The deadline stops the real scanner too: every connection it opened to a
/// target that never answers is closed when the attempt is cancelled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_deadline_stops_a_real_scan_and_closes_its_connections() {
    let mut server = stalled_server().await;
    let queue: Arc<dyn JobQueue> = Arc::new(crate::api::jobs::InMemoryJobQueue::new(10));
    let id = queue
        .enqueue(ScanJob::new(
            server.address.to_string(),
            ScanOptions::quick(),
            None,
        ))
        .await
        .unwrap();
    let job = queue.dequeue().await.unwrap().unwrap();
    let executor = ScanExecutor::new(queue.clone(), 1)
        .with_worker_allowed_cidrs(vec!["127.0.0.0/8".parse().unwrap()])
        .with_max_scan_duration(Duration::from_secs(1));

    let started = Instant::now();
    executor.execute_scan(queue.clone(), job).await;
    assert!(started.elapsed() < Duration::from_secs(10));

    let stored = queue.get_job(&id).await.unwrap().unwrap();
    assert_eq!(stored.status, ScanStatus::Queued, "a timeout is retried");
    assert_eq!(
        stored.error.as_deref(),
        Some("Operation timed out after 1s")
    );
    assert!(server.accepted.load(Ordering::SeqCst) > 0);
    server.expect_all_closed().await;
}

#[tokio::test]
async fn a_panic_while_stopping_a_scan_is_logged() {
    let (output, dispatch) = capture();
    let panicked = tokio::spawn(async { panic!("scan task panicked") }).await;

    let _guard = crate::test_tracing::set_dispatch(&dispatch);
    log_stopped_scan_task(panicked.map(|()| Ok(ScanResults::default())));
    log_stopped_scan_task(Ok(Ok(ScanResults::default())));

    let events = events(&output);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(
        events[0]["fields"]["event_name"],
        "scan_job.task.join_failed"
    );
    assert_eq!(events[0]["fields"]["error_code"], "task_panicked");
}
