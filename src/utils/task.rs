use tokio::task::JoinHandle;
use tracing::{Instrument, instrument::WithSubscriber};

pub(crate) fn spawn_with_current_span<F>(future: F) -> JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    tokio::spawn(
        future
            .with_subscriber(dispatch)
            .instrument(tracing::Span::current()),
    )
}

pub(crate) fn spawn_blocking_with_current_span<F, R>(f: F) -> JoinHandle<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    let span = tracing::Span::current();
    let dispatch = tracing::dispatcher::get_default(|dispatch| dispatch.clone());
    tokio::task::spawn_blocking(move || {
        tracing::dispatcher::with_default(&dispatch, || span.in_scope(f))
    })
}

pub(crate) async fn await_blocking_task<T: Send + 'static>(
    task: JoinHandle<crate::Result<T>>,
    operation: &str,
) -> crate::Result<T> {
    match task.await {
        Ok(result) => result,
        Err(error) => Err(crate::TlsError::Other(format!("{operation}: {error}"))),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{await_blocking_task, spawn_blocking_with_current_span, spawn_with_current_span};
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;

    struct Buffer(Arc<Mutex<Vec<u8>>>);

    struct BufferWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for BufferWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Buffer {
        type Writer = BufferWriter;

        fn make_writer(&'a self) -> Self::Writer {
            BufferWriter(self.0.clone())
        }
    }

    #[test]
    fn spawned_task_keeps_current_span() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(Buffer(output.clone()))
            .finish();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        crate::test_tracing::with_subscriber(subscriber, || {
            let span = tracing::info_span!("http.request", request_id = "request-123");
            runtime.block_on(async move {
                span.in_scope(|| {
                    spawn_with_current_span(async {
                        tracing::info!(event_name = "task.context.test", "task event");
                    })
                })
                .await
                .unwrap();
            });
        });

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value =
            serde_json::from_str(output.lines().next().unwrap()).unwrap();
        assert_eq!(event["fields"]["event_name"], "task.context.test");
        assert_eq!(event["spans"][0]["request_id"], "request-123");
    }

    #[test]
    fn spawned_task_keeps_subscriber_on_multi_thread_runtime() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(Buffer(output.clone()))
            .finish();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        crate::test_tracing::with_subscriber(subscriber, || {
            runtime.block_on(async {
                let span = tracing::info_span!("worker.task", task_id = "task-42");
                span.in_scope(|| {
                    spawn_with_current_span(async {
                        tracing::info!(event_name = "task.dispatch.test", "task event");
                    })
                })
                .await
                .unwrap();
            });
        });

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value =
            serde_json::from_str(output.lines().next().unwrap()).unwrap();
        assert_eq!(event["fields"]["event_name"], "task.dispatch.test");
        assert_eq!(event["spans"][0]["task_id"], "task-42");
    }

    #[test]
    fn spawned_blocking_task_keeps_current_span() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(Buffer(output.clone()))
            .finish();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        crate::test_tracing::with_subscriber(subscriber, || {
            let span = tracing::info_span!("scan.phase", phase = "blocking_probe");
            runtime.block_on(async move {
                span.in_scope(|| {
                    spawn_blocking_with_current_span(|| {
                        tracing::info!(event_name = "blocking_task.context.test", "task event");
                    })
                })
                .await
                .unwrap();
            });
        });

        let logged_output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value =
            serde_json::from_str(logged_output.lines().next().unwrap()).unwrap();
        assert_eq!(event["fields"]["event_name"], "blocking_task.context.test");
        assert_eq!(event["spans"][0]["phase"], "blocking_probe");

        BufferWriter(output.clone())
            .flush()
            .expect("test writer should flush successfully");
    }

    #[test]
    fn blocking_task_join_failure_keeps_operation_context() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            // Same result type as `blocking_task_result_is_returned`, so one
            // instantiation covers both the success and join-failure arms.
            let task = tokio::spawn(async { Ok::<i32, crate::TlsError>(0) });
            task.abort();
            let error = await_blocking_task(task, "TLS probe failed")
                .await
                .expect_err("aborted blocking task should be reported");
            assert!(error.to_string().contains("TLS probe failed"));
        });
    }

    #[test]
    fn blocking_task_result_is_returned() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let task = spawn_blocking_with_current_span(|| Ok::<_, crate::TlsError>(42));
            assert_eq!(
                await_blocking_task(task, "TLS probe")
                    .await
                    .expect("successful task result should be preserved"),
                42
            );
        });
    }
}
