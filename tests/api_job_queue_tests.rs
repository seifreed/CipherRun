#[tokio::test]
async fn test_job_queue_operations() {
    use cipherrun::api::jobs::{InMemoryJobQueue, JobQueue, ScanJob};
    use cipherrun::api::models::request::ScanOptions;

    let queue = InMemoryJobQueue::new(10);
    let job = ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);

    let job_id = queue.enqueue(job.clone()).await.unwrap();
    assert_eq!(job_id, job.id);

    let retrieved = queue.get_job(&job_id).await.unwrap().unwrap();
    assert_eq!(retrieved.target, "example.com:443");
}

#[tokio::test]
async fn executor_observes_panicked_job_while_queue_waits_for_more_work() {
    use cipherrun::Result;
    use cipherrun::api::jobs::{JobQueue, JobUpdate, ScanExecutor, ScanJob};
    use cipherrun::api::models::request::ScanOptions;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::{Mutex, Notify};
    use tracing::instrument::WithSubscriber;

    struct Queue {
        job: Mutex<Option<ScanJob>>,
        dequeue_calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl JobQueue for Queue {
        async fn enqueue(&self, job: ScanJob) -> Result<String> {
            let id = job.id.clone();
            *self.job.lock().await = Some(job);
            Ok(id)
        }

        async fn dequeue(&self) -> Result<Option<ScanJob>> {
            self.dequeue_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(job) = self.job.lock().await.take() {
                Ok(Some(job))
            } else {
                std::future::pending().await
            }
        }

        async fn get_job(&self, _id: &str) -> Result<Option<ScanJob>> {
            panic!("synthetic queue panic in active scan task");
        }

        async fn update_job(&self, _job: &ScanJob) -> Result<()> {
            Ok(())
        }

        async fn update_job_preserving_cancelled(&self, _job: &ScanJob) -> Result<JobUpdate> {
            Ok(JobUpdate::Saved)
        }

        async fn cancel_job(&self, _id: &str) -> Result<bool> {
            Ok(false)
        }

        async fn queue_length(&self) -> Result<usize> {
            Ok(0)
        }

        async fn list_jobs(&self) -> Result<Vec<ScanJob>> {
            Ok(Vec::new())
        }

        async fn active_jobs_count(&self) -> Result<usize> {
            Ok(0)
        }
    }

    #[derive(Clone)]
    struct Output(Arc<std::sync::Mutex<Vec<u8>>>, Arc<Notify>);

    struct Writer(Arc<std::sync::Mutex<Vec<u8>>>, Arc<Notify>);

    impl std::io::Write for Writer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            self.1.notify_one();
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Output {
        type Writer = Writer;

        fn make_writer(&'a self) -> Self::Writer {
            Writer(self.0.clone(), self.1.clone())
        }
    }

    let mut job = ScanJob::new("example.com".to_string(), ScanOptions::full(), None);
    job.mark_queued();
    let queue = Arc::new(Queue {
        job: Mutex::new(Some(job)),
        dequeue_calls: AtomicUsize::new(0),
    });
    let executor = Arc::new(ScanExecutor::new(queue.clone(), 1));
    let output = Arc::new(std::sync::Mutex::new(Vec::new()));
    let notify = Arc::new(Notify::new());
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::ERROR)
        .with_writer(Output(output.clone(), notify.clone()))
        .finish();
    let start = tokio::spawn(
        executor
            .clone()
            .start()
            .with_subscriber(tracing::Dispatch::new(subscriber)),
    );

    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            notify.notified().await;
            let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
            if output.contains("scan_job.task.join_failed") {
                break;
            }
        }
    })
    .await
    .expect("executor should log the active task panic before shutdown");
    assert!(queue.dequeue_calls.load(Ordering::SeqCst) >= 2);

    executor.shutdown().await.unwrap();
    start.await.unwrap().unwrap();

    let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
    assert!(output.contains("\"error_type\":\"panic\""));
    assert!(output.contains("\"error_code\":\"task_panicked\""));
}
