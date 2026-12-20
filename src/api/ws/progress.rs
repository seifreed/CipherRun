use crate::api::models::response::ProgressMessage;
use crate::utils::task::spawn_with_current_span;
use axum::{
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    response::Response,
};
use futures::{Sink, SinkExt, StreamExt};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;
use tracing::{Instrument, Span, debug, error, info, trace, warn};

enum SendFailure<'a> {
    Global(&'static str),
    Scan {
        scan_id: &'a str,
        reason: &'static str,
    },
}

#[cfg_attr(coverage_nightly, inline(never))]
fn report_send_failure(result: Result<(), ()>, context: SendFailure<'_>) -> bool {
    if result.is_ok() {
        return false;
    }
    match context {
        SendFailure::Global(reason) => {
            #[rustfmt::skip]
            debug!(event_name = "websocket.connection.closed", reason, "WebSocket client disconnected");
        }
        SendFailure::Scan { scan_id, reason } => {
            debug!(event_name = "websocket.scan.connection.closed", scan_id = %scan_id, reason, "WebSocket client disconnected");
        }
    }
    true
}

/// AppState subset for WebSocket
pub struct WsState {
    pub progress_tx: broadcast::Sender<ProgressMessage>,
    pub ping_interval_seconds: u64,
}

fn log_send_task_failure(result: std::result::Result<(), tokio::task::JoinError>) {
    if let Err(error) = result {
        let error_code = if error.is_panic() { "panic" } else { "other" };
        #[rustfmt::skip]
        error!(event_name = "websocket.send_task.failed", error_type = "join_error", error_code, "WebSocket send task failed");
    }
}

fn log_receive_task_failure(result: std::result::Result<(), tokio::task::JoinError>) {
    if let Err(error) = result {
        let error_code = if error.is_panic() { "panic" } else { "other" };
        #[rustfmt::skip]
        error!(event_name = "websocket.receive_task.failed", error_type = "join_error", error_code, "WebSocket receive task failed");
    }
}

fn log_scan_receive_task_failure(
    result: std::result::Result<(), tokio::task::JoinError>,
    scan_id: &str,
) {
    if let Err(error) = result {
        let error_code = if error.is_panic() { "panic" } else { "other" };
        #[rustfmt::skip]
        error!(event_name = "websocket.scan.receive_task.failed", scan_id = %scan_id, error_type = "join_error", error_code, "Scan WebSocket receive task failed");
    }
}

#[cfg_attr(coverage_nightly, inline(never))]
async fn wait_for_scan_peer_close(recv_task: &mut tokio::task::JoinHandle<()>, scan_id: &str) {
    match tokio::time::timeout(Duration::from_secs(1), &mut *recv_task).await {
        Ok(Err(error)) => log_scan_receive_task_failure(Err(error), scan_id),
        Err(_) => {
            #[rustfmt::skip]
            warn!(event_name = "websocket.scan.close.timeout", scan_id = %scan_id, timeout_ms = 1000, outcome = "closed", "Scan WebSocket peer did not complete the close handshake");
            recv_task.abort();
        }
        Ok(Ok(())) => {}
    }
}

/// Handle WebSocket upgrade
pub async fn handle_websocket(ws: WebSocketUpgrade, State(state): State<Arc<WsState>>) -> Response {
    let span = Span::current();
    ws.on_upgrade(move |socket| websocket_handler(socket, state).instrument(span))
}

/// WebSocket handler
async fn websocket_handler(socket: WebSocket, state: Arc<WsState>) {
    #[rustfmt::skip]
    info!(event_name = "websocket.connection.established", "WebSocket connection established");

    let (sender, mut receiver) = socket.split();

    // Subscribe to progress updates
    let progress_rx = state.progress_tx.subscribe();
    let ping_interval_seconds = state.ping_interval_seconds;

    // Spawn task to send progress updates
    let mut send_task = spawn_with_current_span(send_global_progress(
        sender,
        progress_rx,
        ping_interval_seconds,
    ));

    // Spawn task to receive messages from client (for ping/pong)
    let mut recv_task = spawn_with_current_span(async move {
        while let Some(msg) = receiver.next().await {
            match msg {
                Ok(Message::Close(_)) => {
                    #[rustfmt::skip]
                    debug!(event_name = "websocket.close.received", "WebSocket client sent close");
                    break;
                }
                Ok(Message::Ping(_data)) => {
                    #[rustfmt::skip]
                    trace!(event_name = "websocket.ping.received", "WebSocket ping received");
                    // Axum automatically handles pong responses
                }
                Ok(Message::Pong(_)) => {
                    #[rustfmt::skip]
                    trace!(event_name = "websocket.pong.received", "WebSocket pong received");
                }
                Ok(Message::Text(text)) => {
                    #[rustfmt::skip]
                    trace!(event_name = "websocket.text.received", message_bytes = text.len(), "Received WebSocket text message");
                    // Could handle client commands here
                }
                Err(_) => {
                    #[rustfmt::skip]
                    error!(event_name = "websocket.receive.failed", error_type = "websocket_transport", "WebSocket connection failed");
                    break;
                }
                Ok(Message::Binary(_)) => {
                    #[rustfmt::skip]
                    trace!(event_name = "websocket.binary.received", "WebSocket binary frame received");
                }
            }
        }
    });

    // Wait for either task to complete
    tokio::select! {
        result = (&mut send_task) => {
            log_send_task_failure(result);
            recv_task.abort();
        }
        result = (&mut recv_task) => {
            log_receive_task_failure(result);
            send_task.abort();
        }
    }

    #[rustfmt::skip]
    info!(event_name = "websocket.connection.closed", "WebSocket connection closed");
}

#[cfg_attr(coverage_nightly, inline(never))]
async fn send_global_progress<S>(
    mut sender: S,
    mut progress_rx: broadcast::Receiver<ProgressMessage>,
    ping_interval_seconds: u64,
) where
    S: Sink<Message> + Unpin,
{
    let mut ping_interval = tokio::time::interval(Duration::from_secs(ping_interval_seconds));
    ping_interval.tick().await;

    loop {
        tokio::select! {
            progress = progress_rx.recv() => {
                match progress {
                    Ok(progress) => {
                        let json = serde_json::to_string(&progress)
                            .expect("ProgressMessage fields are serializable");
                        if report_send_failure(
                            sender.send(Message::Text(json.into())).await.map_err(|_| ()),
                            SendFailure::Global("send_failed"),
                        ) { break; }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        #[rustfmt::skip]
                        warn!(event_name = "websocket.progress.lagged", skipped_messages = skipped, outcome = "continuing", "WebSocket progress receiver lagged");
                        continue;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            _ = ping_interval.tick() => {
                if report_send_failure(
                    sender.send(Message::Ping(Vec::new().into())).await.map_err(|_| ()),
                    SendFailure::Global("ping_send_failed"),
                ) { break; }
            }
        }
    }
}

#[cfg_attr(coverage_nightly, inline(never))]
async fn send_scan_progress<S>(
    mut sender: S,
    mut progress_rx: broadcast::Receiver<ProgressMessage>,
    scan_id: String,
    ping_interval_seconds: u64,
) -> bool
where
    S: Sink<Message> + Unpin,
{
    let mut wait_for_close = false;
    let mut ping_interval = tokio::time::interval(Duration::from_secs(ping_interval_seconds));
    ping_interval.tick().await;

    loop {
        tokio::select! {
            progress = progress_rx.recv() => {
                match progress {
                    Ok(progress) => {
                        if progress.scan_id != scan_id {
                            continue;
                        }

                        let json = serde_json::to_string(&progress)
                            .expect("ProgressMessage fields are serializable");
                        if report_send_failure(
                            sender.send(Message::Text(json.into())).await.map_err(|_| ()),
                            SendFailure::Scan {
                                scan_id: &scan_id,
                                reason: "progress_send_failed",
                            },
                        ) { break; }

                        if matches!(progress.msg_type.as_str(), "completed" | "failed" | "cancelled") {
                            #[rustfmt::skip]
                            debug!(event_name = "websocket.scan.stream.completed", scan_id = %scan_id, progress_type = %progress.msg_type, "Closing completed scan progress stream");
                            wait_for_close = !report_send_failure(
                                sender.send(Message::Close(None)).await.map_err(|_| ()),
                                SendFailure::Scan {
                                    scan_id: &scan_id,
                                    reason: "close_send_failed",
                                },
                            );
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        #[rustfmt::skip]
                        warn!(event_name = "websocket.scan.progress.lagged", scan_id = %scan_id, skipped_messages = skipped, outcome = "closed", "Progress stream lagged; closing scan stream");
                        let notice = serde_json::json!({
                            "type": "lagged",
                            "scan_id": scan_id,
                            "message": "Progress stream fell behind and was closed; \
                                        reconnect or poll the scan status endpoint for the final result",
                        });
                        let json = notice.to_string();
                        if report_send_failure(
                            sender.send(Message::Text(json.into())).await.map_err(|_| ()),
                            SendFailure::Scan {
                                scan_id: &scan_id,
                                reason: "lag_notice_send_failed",
                            },
                        ) { break; }
                        wait_for_close = !report_send_failure(
                            sender.send(Message::Close(None)).await.map_err(|_| ()),
                            SendFailure::Scan {
                                scan_id: &scan_id,
                                reason: "lag_close_send_failed",
                            },
                        );
                        break;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            _ = ping_interval.tick() => {
                if report_send_failure(
                    sender.send(Message::Ping(Vec::new().into())).await.map_err(|_| ()),
                    SendFailure::Scan {
                        scan_id: &scan_id,
                        reason: "ping_send_failed",
                    },
                ) { break; }
            }
        }
    }
    wait_for_close
}

/// Handle WebSocket for specific scan
pub async fn handle_scan_websocket(
    ws: WebSocketUpgrade,
    scan_id: String,
    State(state): State<Arc<WsState>>,
) -> Response {
    let span = Span::current();
    ws.on_upgrade(move |socket| scan_websocket_handler(socket, scan_id, state).instrument(span))
}

/// WebSocket handler for specific scan
pub async fn scan_websocket_handler(socket: WebSocket, scan_id: String, state: Arc<WsState>) {
    #[rustfmt::skip]
    info!(event_name = "websocket.scan.connection.established", scan_id = %scan_id, "WebSocket connection established for scan");

    let (sender, receiver) = socket.split();
    scan_websocket_connection(
        sender,
        receiver,
        scan_id,
        state.progress_tx.subscribe(),
        state.ping_interval_seconds,
    )
    .await;
}

async fn scan_websocket_connection<S, R, E>(
    mut sender: S,
    mut receiver: R,
    scan_id: String,
    progress_rx: broadcast::Receiver<ProgressMessage>,
    ping_interval_seconds: u64,
) where
    S: Sink<Message> + Unpin + Send + 'static,
    R: futures::Stream<Item = Result<Message, E>> + Unpin + Send + 'static,
    E: Send + 'static,
{
    // Send initial connection message
    let init_msg = serde_json::json!({
        "type": "connected",
        "scan_id": scan_id,
        "message": "Connected to scan progress stream"
    });

    let json = init_msg.to_string();
    if report_send_failure(
        sender
            .send(Message::Text(json.into()))
            .await
            .map_err(|_| ()),
        SendFailure::Scan {
            scan_id: &scan_id,
            reason: "initial_message_send_failed",
        },
    ) {
        return;
    }

    // Spawn task to send progress updates for this specific scan
    let mut send_task = spawn_with_current_span(send_scan_progress(
        sender,
        progress_rx,
        scan_id.clone(),
        ping_interval_seconds,
    ));

    // Spawn task to receive messages from client
    let scan_id_recv = scan_id.clone();
    let mut recv_task = spawn_with_current_span(async move {
        while let Some(msg) = receiver.next().await {
            match msg {
                Ok(Message::Close(_)) => {
                    #[rustfmt::skip]
                    debug!(event_name = "websocket.scan.close.received", scan_id = %scan_id_recv, "WebSocket client closed scan stream");
                    break;
                }
                Ok(Message::Ping(_)) => {
                    #[rustfmt::skip]
                    trace!(event_name = "websocket.scan.ping.received", scan_id = %scan_id_recv, "WebSocket ping received");
                }
                Ok(Message::Pong(_)) => {
                    #[rustfmt::skip]
                    trace!(event_name = "websocket.scan.pong.received", scan_id = %scan_id_recv, "WebSocket pong received");
                }
                Ok(Message::Text(text)) => {
                    #[rustfmt::skip]
                    trace!(event_name = "websocket.scan.text.received", scan_id = %scan_id_recv, message_bytes = text.len(), "Received WebSocket text message");
                }
                Err(_) => {
                    #[rustfmt::skip]
                    error!(event_name = "websocket.receive.failed", scan_id = %scan_id_recv, error_type = "websocket_transport", "WebSocket receive failed");
                    break;
                }
                Ok(Message::Binary(_)) => {
                    #[rustfmt::skip]
                    trace!(event_name = "websocket.scan.binary.received", scan_id = %scan_id_recv, "WebSocket binary frame received");
                }
            }
        }
    });

    // Wait for either task to complete
    tokio::select! {
        result = (&mut send_task) => {
            let wait_for_close = match result {
                Ok(wait_for_close) => wait_for_close,
                Err(error) => {
                    let error_code = if error.is_panic() { "panic" } else { "other" };
                    #[rustfmt::skip]
                    error!(event_name = "websocket.scan.send_task.failed", scan_id = %scan_id, error_type = "join_error", error_code, "Scan WebSocket send task failed");
                    false
                }
            };
            if wait_for_close {
                wait_for_scan_peer_close(&mut recv_task, &scan_id).await;
            } else {
                recv_task.abort();
            }
        }
        result = (&mut recv_task) => {
            log_scan_receive_task_failure(result, &scan_id);
            send_task.abort();
        }
    }

    #[rustfmt::skip]
    info!(event_name = "websocket.scan.connection.closed", scan_id = %scan_id, "WebSocket connection closed for scan");
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::models::response::ProgressMessage;
    use axum::{Router, extract::Path, routing::get};
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex, OnceLock};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;
    use tokio_tungstenite::tungstenite::Message as ClientMessage;

    struct FailingSink;

    impl Sink<Message> for FailingSink {
        type Error = io::Error;

        fn poll_ready(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::result::Result<(), Self::Error>> {
            std::task::Poll::Ready(Err(io::Error::other("test send failure")))
        }

        fn start_send(
            self: std::pin::Pin<&mut Self>,
            _item: Message,
        ) -> std::result::Result<(), Self::Error> {
            unreachable!("poll_ready rejects the initial frame")
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::result::Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::result::Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    static TEST_SUBSCRIBER: OnceLock<()> = OnceLock::new();
    static TEST_LOGS: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    static SERVER_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn progress_senders_stop_when_the_broadcast_channel_closes() {
        let (global_tx, global_rx) = broadcast::channel(1);
        drop(global_tx);
        send_global_progress(futures::sink::drain(), global_rx, 30).await;

        let (scan_tx, scan_rx) = broadcast::channel(1);
        drop(scan_tx);
        assert!(
            !send_scan_progress(
                futures::sink::drain(),
                scan_rx,
                "scan-closed".to_string(),
                30,
            )
            .await
        );
    }

    #[tokio::test]
    async fn initial_scan_message_send_failure_stops_the_connection_handler() {
        let (tx, _) = broadcast::channel(8);
        let state = Arc::new(WsState {
            progress_tx: tx,
            ping_interval_seconds: 30,
        });
        let (_, shutdown) = start_test_server(state.clone()).await;
        let log_start = TEST_LOGS
            .get()
            .expect("test log output should be installed")
            .lock()
            .expect("test log buffer should remain available")
            .len();

        scan_websocket_connection(
            FailingSink,
            futures::stream::empty::<std::result::Result<Message, io::Error>>(),
            "scan-initial-send-failure".to_string(),
            state.progress_tx.subscribe(),
            30,
        )
        .await;

        let event = events_since(log_start)
            .into_iter()
            .find(|event| event["fields"]["event_name"] == "websocket.scan.connection.closed")
            .expect("failed initial scan message should be logged as a closed connection");
        assert_eq!(event["fields"]["reason"], "initial_message_send_failed");
        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn websocket_send_failure_is_reported_without_changing_success() {
        let (tx, _) = broadcast::channel(8);
        let state = Arc::new(WsState {
            progress_tx: tx,
            ping_interval_seconds: 30,
        });
        let (_, shutdown) = start_test_server(state).await;
        let log_start = TEST_LOGS
            .get()
            .expect("test log output should be installed")
            .lock()
            .expect("test log buffer should remain available")
            .len();

        assert!(!report_send_failure(
            Ok(()),
            SendFailure::Global("send_failed")
        ));
        assert!(report_send_failure(
            Err(()),
            SendFailure::Global("send_failed")
        ));
        assert!(report_send_failure(
            Err(()),
            SendFailure::Scan {
                scan_id: "scan-test",
                reason: "send_failed",
            }
        ));

        let events = events_since(log_start);
        let global = events
            .iter()
            .find(|event| event["fields"]["event_name"] == "websocket.connection.closed")
            .expect("global send failure should be logged");
        assert_eq!(global["fields"]["reason"], "send_failed");
        let scan = events
            .iter()
            .find(|event| event["fields"]["event_name"] == "websocket.scan.connection.closed")
            .expect("scan send failure should be logged");
        assert_eq!(scan["fields"]["scan_id"], "scan-test");
        let _ = shutdown.send(());
    }

    #[derive(Clone)]
    struct TestLogWriter(Arc<Mutex<Vec<u8>>>);

    struct TestLogWriterGuard(Arc<Mutex<Vec<u8>>>);

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for TestLogWriter {
        type Writer = TestLogWriterGuard;

        fn make_writer(&'a self) -> Self::Writer {
            TestLogWriterGuard(Arc::clone(&self.0))
        }
    }

    impl Write for TestLogWriterGuard {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .map_err(|_| io::Error::other("test log buffer lock poisoned"))?
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    async fn scan_websocket_route(
        ws: WebSocketUpgrade,
        Path(scan_id): Path<String>,
        State(state): State<Arc<WsState>>,
    ) -> Response {
        handle_scan_websocket(ws, scan_id, State(state)).await
    }

    async fn websocket_route(ws: WebSocketUpgrade, State(state): State<Arc<WsState>>) -> Response {
        handle_websocket(ws, State(state)).await
    }

    async fn start_test_server(state: Arc<WsState>) -> (String, oneshot::Sender<()>) {
        let server_test_guard = SERVER_TEST_LOCK.lock().await;
        let app = Router::new()
            .route("/", get(websocket_route))
            .route("/{scan_id}", get(scan_websocket_route))
            .with_state(state);
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("address should resolve");
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        TEST_SUBSCRIBER.get_or_init(|| {
            let logs = Arc::new(Mutex::new(Vec::new()));
            let subscriber = tracing_subscriber::fmt()
                .json()
                .with_max_level(tracing::Level::TRACE)
                .with_writer(TestLogWriter(Arc::clone(&logs)))
                .finish();
            tracing::subscriber::set_global_default(subscriber)
                .expect("test subscriber should install once");
            TEST_LOGS
                .set(logs)
                .expect("test log output should install once");
        });
        let server = async move {
            let _server_test_guard = server_test_guard;
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await;
        }
        .instrument(tracing::info_span!("test.websocket.server"));
        tokio::spawn(server);
        (format!("ws://{addr}"), shutdown_tx)
    }

    async fn next_text(
        socket: &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    ) -> serde_json::Value {
        let message = tokio::time::timeout(Duration::from_secs(2), socket.next())
            .await
            .expect("websocket message should arrive")
            .expect("websocket should remain open")
            .expect("websocket receive should succeed");
        let ClientMessage::Text(text) = message else {
            panic!("expected a text websocket frame, got {message:?}");
        };
        serde_json::from_str(&text).expect("websocket frame should contain JSON")
    }

    fn events_since(log_start: usize) -> Vec<serde_json::Value> {
        let logs = TEST_LOGS
            .get()
            .expect("test log output should be installed")
            .lock()
            .expect("test log buffer should remain available");
        String::from_utf8_lossy(&logs[log_start..])
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()
    }

    async fn wait_for_event(log_start: usize, event_name: &str) -> serde_json::Value {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(event) = events_since(log_start)
                    .into_iter()
                    .find(|event| event["fields"]["event_name"] == event_name)
                {
                    return event;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("websocket failure event should be logged")
    }

    #[tokio::test]
    async fn test_ws_state_broadcast_sends_progress() {
        let (tx, mut rx) = broadcast::channel(8);
        let state = WsState {
            progress_tx: tx.clone(),
            ping_interval_seconds: 30,
        };

        let msg = ProgressMessage::new("scan1", 5, "stage");
        state.progress_tx.send(msg.clone()).expect("send ok");

        let received = rx.recv().await.expect("recv ok");
        assert_eq!(received.scan_id, "scan1");
        assert_eq!(received.progress, 5);
        assert_eq!(received.stage, "stage");
    }

    #[tokio::test]
    async fn test_websocket_streams_progress_and_stops_on_client_close() {
        let (tx, _) = broadcast::channel(8);
        let state = Arc::new(WsState {
            progress_tx: tx.clone(),
            ping_interval_seconds: 30,
        });
        let (url, shutdown) = start_test_server(state).await;
        let log_start = TEST_LOGS
            .get()
            .expect("test log output should be installed")
            .lock()
            .expect("test log buffer should remain available")
            .len();
        let (mut socket, _) = tokio_tungstenite::connect_async(&url)
            .await
            .expect("websocket should connect");

        tokio::time::timeout(Duration::from_secs(2), async {
            while tx.receiver_count() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("websocket should subscribe to progress");
        tx.send(ProgressMessage::new("global-scan", 40, "running"))
            .expect("progress should broadcast");
        let progress = next_text(&mut socket).await;
        assert_eq!(progress["scan_id"], "global-scan");
        assert_eq!(progress["progress"], 40);

        socket
            .send(ClientMessage::Ping(vec![3].into()))
            .await
            .expect("ping frame should send");
        let pong = tokio::time::timeout(Duration::from_secs(2), socket.next())
            .await
            .expect("server should answer the ping")
            .expect("websocket should remain open")
            .expect("pong receive should succeed");
        assert!(matches!(pong, ClientMessage::Pong(_)));
        socket
            .send(ClientMessage::Text("client command".into()))
            .await
            .expect("text frame should send");
        socket
            .send(ClientMessage::Binary(vec![4].into()))
            .await
            .expect("binary frame should send");
        socket
            .send(ClientMessage::Pong(vec![5].into()))
            .await
            .expect("pong frame should send");
        socket
            .send(ClientMessage::Close(None))
            .await
            .expect("close frame should send");
        tokio::time::timeout(Duration::from_secs(2), async {
            while tx.receiver_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("websocket should stop after the client closes");

        let events = events_since(log_start);
        assert!(
            events.iter().any(|event| {
                event["fields"]["event_name"] == "websocket.connection.established"
            })
        );
        assert!(
            events
                .iter()
                .any(|event| event["fields"]["event_name"] == "websocket.connection.closed")
        );
        for event_name in [
            "websocket.ping.received",
            "websocket.pong.received",
            "websocket.text.received",
            "websocket.binary.received",
            "websocket.close.received",
        ] {
            assert!(
                events
                    .iter()
                    .any(|event| event["fields"]["event_name"] == event_name),
                "{event_name} event missing"
            );
        }

        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn websocket_send_task_panics_are_logged_at_both_boundaries() {
        let (tx, _) = broadcast::channel(8);
        let state = Arc::new(WsState {
            progress_tx: tx,
            ping_interval_seconds: 0,
        });
        let (url, shutdown) = start_test_server(state).await;
        let log_start = TEST_LOGS
            .get()
            .expect("test log output should be installed")
            .lock()
            .expect("test log buffer should remain available")
            .len();

        let (global_socket, _) = tokio_tungstenite::connect_async(&url)
            .await
            .expect("global websocket should connect");
        let global_error = wait_for_event(log_start, "websocket.send_task.failed").await;
        assert_eq!(global_error["fields"]["error_code"], "panic");
        drop(global_socket);

        let (mut scan_socket, _) = tokio_tungstenite::connect_async(format!("{url}/panic-scan"))
            .await
            .expect("scan websocket should connect");
        assert_eq!(next_text(&mut scan_socket).await["type"], "connected");
        let scan_error = wait_for_event(log_start, "websocket.scan.send_task.failed").await;
        assert_eq!(scan_error["fields"]["error_code"], "panic");

        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn successful_send_task_does_not_log_a_failure() {
        let (tx, _) = broadcast::channel(8);
        let state = Arc::new(WsState {
            progress_tx: tx,
            ping_interval_seconds: 30,
        });
        let (_, shutdown) = start_test_server(state).await;
        let log_start = TEST_LOGS
            .get()
            .expect("test log output should be installed")
            .lock()
            .expect("test log buffer should remain available")
            .len();

        log_send_task_failure(Ok(()));

        assert!(
            events_since(log_start)
                .iter()
                .all(|event| event["fields"]["event_name"] != "websocket.send_task.failed")
        );
        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn cancelled_send_task_logs_a_non_panic_failure() {
        let (tx, _) = broadcast::channel(8);
        let state = Arc::new(WsState {
            progress_tx: tx,
            ping_interval_seconds: 30,
        });
        let (_, shutdown) = start_test_server(state).await;
        let log_start = TEST_LOGS
            .get()
            .expect("test log output should be installed")
            .lock()
            .expect("test log buffer should remain available")
            .len();
        let task = tokio::spawn(async { std::future::pending::<()>().await });
        task.abort();

        log_send_task_failure(Err(task.await.expect_err("task should be cancelled")));

        let event = events_since(log_start)
            .into_iter()
            .find(|event| event["fields"]["event_name"] == "websocket.send_task.failed")
            .expect("cancelled send task should be logged");
        assert_eq!(event["fields"]["error_code"], "other");
        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn receive_task_join_failures_log_error_type_and_scan_context() {
        let (tx, _) = broadcast::channel(8);
        let state = Arc::new(WsState {
            progress_tx: tx,
            ping_interval_seconds: 30,
        });
        let (_, shutdown) = start_test_server(state).await;
        let log_start = TEST_LOGS
            .get()
            .expect("test log output should be installed")
            .lock()
            .expect("test log buffer should remain available")
            .len();

        let panicked = tokio::spawn(async { panic!("test receive task panic") })
            .await
            .expect_err("test task should panic");
        log_receive_task_failure(Err(panicked));

        let cancelled = tokio::spawn(async { std::future::pending::<()>().await });
        cancelled.abort();
        log_receive_task_failure(Err(cancelled
            .await
            .expect_err("test task should be cancelled")));

        let cancelled = tokio::spawn(async { std::future::pending::<()>().await });
        cancelled.abort();
        log_scan_receive_task_failure(
            Err(cancelled.await.expect_err("test task should be cancelled")),
            "scan-123",
        );

        let mut close_panicked = tokio::spawn(async { panic!("test close receive task panic") });
        wait_for_scan_peer_close(&mut close_panicked, "scan-456").await;

        let events = events_since(log_start);
        let global = events
            .iter()
            .find(|event| event["fields"]["event_name"] == "websocket.receive_task.failed")
            .expect("global receive task failure should be logged");
        assert_eq!(global["fields"]["error_code"], "panic");
        assert_eq!(global["fields"]["error_type"], "join_error");
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "websocket.receive_task.failed"
                && event["fields"]["error_code"] == "other"
        }));

        let scan = events
            .iter()
            .find(|event| event["fields"]["event_name"] == "websocket.scan.receive_task.failed")
            .expect("scan receive task failure should be logged");
        assert_eq!(scan["fields"]["scan_id"], "scan-123");
        assert_eq!(scan["fields"]["error_code"], "other");
        assert_eq!(scan["fields"]["error_type"], "join_error");
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "websocket.scan.receive_task.failed"
                && event["fields"]["scan_id"] == "scan-456"
                && event["fields"]["error_code"] == "panic"
        }));
        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn malformed_client_frames_are_logged_for_global_and_scan_streams() {
        let (tx, _) = broadcast::channel(8);
        let state = Arc::new(WsState {
            progress_tx: tx,
            ping_interval_seconds: 30,
        });
        let (url, shutdown) = start_test_server(state).await;
        let address = url.strip_prefix("ws://").expect("test URL should use ws");
        let log_start = TEST_LOGS
            .get()
            .expect("test log output should be installed")
            .lock()
            .expect("test log buffer should remain available")
            .len();

        for path in ["/", "/malformed-scan"] {
            let mut socket = tokio::net::TcpStream::connect(address)
                .await
                .expect("websocket TCP connection should open");
            socket
                .write_all(
                    format!(
                        "GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .expect("websocket upgrade request should send");

            let mut response = Vec::new();
            while !response.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                socket
                    .read_exact(&mut byte)
                    .await
                    .expect("websocket upgrade response should arrive");
                response.push(byte[0]);
            }
            assert!(response.starts_with(b"HTTP/1.1 101"));

            // RSV1 is invalid because the server did not negotiate compression.
            socket
                .write_all(&[0xC1, 0x80, 0, 0, 0, 0])
                .await
                .expect("malformed websocket frame should send");
            let mut remaining = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), socket.read_to_end(&mut remaining))
                .await
                .expect("server should close after the protocol error")
                .expect("websocket stream should close cleanly");
        }

        let logs = TEST_LOGS
            .get()
            .expect("test log output should be installed")
            .lock()
            .expect("test log buffer should remain available");
        let events = String::from_utf8_lossy(&logs[log_start..])
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .collect::<Vec<_>>();
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "websocket.receive.failed"
                && event["fields"]["scan_id"] == "malformed-scan"
        }));
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "websocket.receive.failed"
                && event["fields"]["error_type"] == "websocket_transport"
        }));

        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn test_websocket_logs_send_task_panic() {
        let (tx, _) = broadcast::channel(8);
        let state = Arc::new(WsState {
            progress_tx: tx,
            ping_interval_seconds: 0,
        });
        let (url, shutdown) = start_test_server(state).await;
        let log_start = TEST_LOGS
            .get()
            .expect("test log output should be installed")
            .lock()
            .expect("test log buffer should remain available")
            .len();
        let (_socket, _) = tokio_tungstenite::connect_async(&url)
            .await
            .expect("websocket should connect");

        let event = wait_for_event(log_start, "websocket.send_task.failed").await;
        assert_eq!(event["fields"]["error_code"], "panic");
        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn test_websocket_sends_periodic_ping_without_progress_messages() {
        let (tx, _) = broadcast::channel(8);
        let state = Arc::new(WsState {
            progress_tx: tx.clone(),
            ping_interval_seconds: 1,
        });
        let (url, shutdown) = start_test_server(state).await;
        let (mut socket, _) = tokio_tungstenite::connect_async(&url)
            .await
            .expect("websocket should connect");

        tokio::time::timeout(Duration::from_secs(2), async {
            while tx.receiver_count() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("websocket should subscribe to progress");
        let ping = tokio::time::timeout(Duration::from_secs(3), socket.next())
            .await
            .expect("server should send a periodic ping")
            .expect("websocket should remain open")
            .expect("ping frame should be received");
        assert!(matches!(ping, ClientMessage::Ping(_)));

        socket
            .send(ClientMessage::Close(None))
            .await
            .expect("close frame should send");

        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn test_scan_websocket_sends_periodic_ping_without_progress_messages() {
        let (tx, _) = broadcast::channel(8);
        let state = Arc::new(WsState {
            progress_tx: tx.clone(),
            ping_interval_seconds: 1,
        });
        let (url, shutdown) = start_test_server(state).await;
        let (mut socket, _) = tokio_tungstenite::connect_async(format!("{url}/scan-ping"))
            .await
            .expect("scan websocket should connect");

        let connected = next_text(&mut socket).await;
        assert_eq!(connected["type"], "connected");
        assert_eq!(connected["scan_id"], "scan-ping");

        let ping = tokio::time::timeout(Duration::from_secs(2), socket.next())
            .await
            .expect("scan websocket should send a periodic ping")
            .expect("scan websocket should remain open")
            .expect("ping frame should be valid");
        assert!(matches!(ping, ClientMessage::Ping(_)));

        socket
            .send(ClientMessage::Close(None))
            .await
            .expect("client close should send");
        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn test_scan_websocket_receives_client_frames_until_close() {
        let (tx, _) = broadcast::channel(8);
        let state = Arc::new(WsState {
            progress_tx: tx.clone(),
            ping_interval_seconds: 30,
        });
        let (url, shutdown) = start_test_server(state).await;
        let log_start = TEST_LOGS
            .get()
            .expect("test log output should be installed")
            .lock()
            .expect("test log buffer should remain available")
            .len();
        let (mut socket, _) = tokio_tungstenite::connect_async(format!("{url}/scan-input"))
            .await
            .expect("scan websocket should connect");

        let connected = next_text(&mut socket).await;
        assert_eq!(connected["type"], "connected");

        tokio::time::timeout(Duration::from_secs(2), async {
            while tx.receiver_count() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("scan websocket should subscribe to progress");

        for frame in [
            ClientMessage::Ping(vec![1].into()),
            ClientMessage::Text("client command".into()),
            ClientMessage::Binary(vec![2].into()),
            ClientMessage::Pong(vec![3].into()),
            ClientMessage::Close(None),
        ] {
            socket.send(frame).await.expect("client frame should send");
        }

        tokio::time::timeout(Duration::from_secs(2), async {
            while tx.receiver_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("handler should stop after processing the client close");
        let events = events_since(log_start);
        for event_name in [
            "websocket.scan.ping.received",
            "websocket.scan.pong.received",
            "websocket.scan.text.received",
            "websocket.scan.binary.received",
            "websocket.scan.close.received",
        ] {
            assert!(
                events.iter().any(|event| {
                    event["fields"]["event_name"] == event_name
                        && event["fields"]["scan_id"] == "scan-input"
                }),
                "{event_name} event missing"
            );
        }
        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn test_websocket_resumes_after_progress_receiver_lags() {
        let (tx, _) = broadcast::channel(1);
        let state = Arc::new(WsState {
            progress_tx: tx.clone(),
            ping_interval_seconds: 30,
        });
        let (url, shutdown) = start_test_server(state).await;
        let log_start = TEST_LOGS
            .get()
            .expect("test log output should be installed")
            .lock()
            .expect("test log buffer should remain available")
            .len();
        let (mut socket, _) = tokio_tungstenite::connect_async(&url)
            .await
            .expect("websocket should connect");

        tokio::time::timeout(Duration::from_secs(2), async {
            while tx.receiver_count() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("websocket should subscribe to progress");
        for progress in 0..100 {
            tx.send(ProgressMessage::new("global-scan", progress, "running"))
                .expect("progress should broadcast");
        }

        let latest = next_text(&mut socket).await;
        assert_eq!(latest["scan_id"], "global-scan");
        assert_eq!(latest["progress"], 99);
        socket
            .send(ClientMessage::Close(None))
            .await
            .expect("close frame should send");
        let logs = TEST_LOGS
            .get()
            .expect("test log output should be installed")
            .lock()
            .expect("test log buffer should remain available");
        let events = String::from_utf8_lossy(&logs[log_start..])
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .collect::<Vec<_>>();
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "websocket.progress.lagged"
                && event["fields"]["outcome"] == "continuing"
                && event["fields"]["skipped_messages"]
                    .as_u64()
                    .unwrap_or_default()
                    > 0
        }));
        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn test_scan_websocket_filters_other_scans_and_closes_when_complete() {
        let (tx, _) = broadcast::channel(8);
        let state = Arc::new(WsState {
            progress_tx: tx.clone(),
            ping_interval_seconds: 30,
        });
        let (url, shutdown) = start_test_server(state).await;
        let log_start = TEST_LOGS
            .get()
            .expect("test log output should be installed")
            .lock()
            .expect("test log buffer should remain available")
            .len();
        let (mut socket, _) = tokio_tungstenite::connect_async(format!("{url}/requested-scan"))
            .await
            .expect("websocket should connect");

        let connected = next_text(&mut socket).await;
        assert_eq!(connected["type"], "connected");
        assert_eq!(connected["scan_id"], "requested-scan");

        socket
            .send(ClientMessage::Ping(vec![1].into()))
            .await
            .expect("ping should send");
        let pong = tokio::time::timeout(Duration::from_secs(2), socket.next())
            .await
            .expect("server should answer the ping")
            .expect("websocket should remain open")
            .expect("pong receive should succeed");
        assert!(matches!(pong, ClientMessage::Pong(_)));
        socket
            .send(ClientMessage::Text("client command".into()))
            .await
            .expect("text frame should send");
        socket
            .send(ClientMessage::Binary(vec![1].into()))
            .await
            .expect("binary frame should send");
        socket
            .send(ClientMessage::Pong(vec![2].into()))
            .await
            .expect("pong frame should send");

        tx.send(ProgressMessage::new("other-scan", 10, "ignored"))
            .expect("other scan progress should broadcast");
        tx.send(ProgressMessage::new("requested-scan", 25, "running"))
            .expect("requested scan progress should broadcast");
        let progress = next_text(&mut socket).await;
        assert_eq!(progress["scan_id"], "requested-scan");
        assert_eq!(progress["progress"], 25);

        tx.send(ProgressMessage::completed("requested-scan"))
            .expect("completion should broadcast");
        let completed = next_text(&mut socket).await;
        assert_eq!(completed["msg_type"], "completed");
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), socket.next())
                .await
                .expect("websocket should close after completion")
                .expect("close frame should be received")
                .expect("websocket receive should succeed"),
            ClientMessage::Close(_)
        ));

        let events = events_since(log_start);
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "websocket.scan.stream.completed"
                && event["fields"]["scan_id"] == "requested-scan"
                && event["fields"]["progress_type"] == "completed"
        }));

        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn test_scan_websocket_closes_on_failure_and_cancellation() {
        let (tx, _) = broadcast::channel(8);
        let state = Arc::new(WsState {
            progress_tx: tx.clone(),
            ping_interval_seconds: 30,
        });
        let (url, shutdown) = start_test_server(state).await;

        for (scan_id, terminal_message) in [
            (
                "failed-scan",
                ProgressMessage::failed("failed-scan", "scan failed"),
            ),
            (
                "cancelled-scan",
                ProgressMessage::cancelled("cancelled-scan", 42),
            ),
        ] {
            let (mut socket, _) = tokio_tungstenite::connect_async(format!("{url}/{scan_id}"))
                .await
                .expect("scan websocket should connect");
            let connected = next_text(&mut socket).await;
            assert_eq!(connected["scan_id"], scan_id);

            tokio::time::timeout(Duration::from_secs(2), async {
                while tx.receiver_count() == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("scan websocket should subscribe to progress");
            tx.send(terminal_message)
                .expect("terminal progress should broadcast");

            let terminal = next_text(&mut socket).await;
            assert_eq!(
                terminal["msg_type"],
                if scan_id == "failed-scan" {
                    "failed"
                } else {
                    "cancelled"
                }
            );
            assert!(matches!(
                tokio::time::timeout(Duration::from_secs(2), socket.next())
                    .await
                    .expect("terminal scan websocket should close")
                    .expect("close frame should be received")
                    .expect("websocket receive should succeed"),
                ClientMessage::Close(_)
            ));
        }

        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn test_scan_websocket_reports_lag_and_closes() {
        let (tx, _) = broadcast::channel(1);
        let state = Arc::new(WsState {
            progress_tx: tx.clone(),
            ping_interval_seconds: 30,
        });
        let (url, shutdown) = start_test_server(state).await;
        let (mut socket, _) = tokio_tungstenite::connect_async(format!("{url}/requested-scan"))
            .await
            .expect("websocket should connect");
        let log_start = TEST_LOGS
            .get()
            .expect("test log output should be installed")
            .lock()
            .expect("test log buffer should remain available")
            .len();

        let connected = next_text(&mut socket).await;
        assert_eq!(connected["type"], "connected");

        for progress in 0..10 {
            tx.send(ProgressMessage::new("requested-scan", progress, "running"))
                .expect("progress should broadcast");
        }

        let lag_notice = next_text(&mut socket).await;
        assert_eq!(lag_notice["type"], "lagged");
        assert_eq!(lag_notice["scan_id"], "requested-scan");
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), socket.next())
                .await
                .expect("lagged websocket should close")
                .expect("close frame should be received")
                .expect("websocket receive should succeed"),
            ClientMessage::Close(_)
        ));

        let logs = TEST_LOGS
            .get()
            .expect("test log output should be installed")
            .lock()
            .expect("test log buffer should remain available");
        let events = String::from_utf8_lossy(&logs[log_start..])
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .collect::<Vec<_>>();
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "websocket.scan.progress.lagged"
                && event["fields"]["outcome"] == "closed"
        }));

        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn test_scan_websocket_times_out_when_peer_does_not_finish_close() {
        let (tx, _) = broadcast::channel(8);
        let state = Arc::new(WsState {
            progress_tx: tx.clone(),
            ping_interval_seconds: 30,
        });
        let (url, shutdown) = start_test_server(state).await;
        let log_start = TEST_LOGS
            .get()
            .expect("test log output should be installed")
            .lock()
            .expect("test log buffer should remain available")
            .len();
        let address = url.strip_prefix("ws://").expect("test URL should use ws");
        let mut socket = tokio::net::TcpStream::connect(address)
            .await
            .expect("websocket TCP connection should open");
        socket
            .write_all(
                format!(
                    "GET /requested-scan HTTP/1.1\r\nHost: {address}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .expect("websocket upgrade request should send");
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            socket
                .read_exact(&mut byte)
                .await
                .expect("websocket upgrade response should arrive");
            response.push(byte[0]);
        }
        assert!(response.starts_with(b"HTTP/1.1 101"));
        tokio::time::timeout(Duration::from_secs(2), async {
            while tx.receiver_count() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("websocket should subscribe to progress");
        tx.send(ProgressMessage::completed("requested-scan"))
            .expect("completion should broadcast");

        let started = std::time::Instant::now();
        let mut frames = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), socket.read_to_end(&mut frames))
            .await
            .expect("server should close after the close-handshake timeout")
            .expect("websocket stream should close cleanly");
        assert!(started.elapsed() >= Duration::from_millis(900));
        assert!(!frames.is_empty());
        let events = events_since(log_start);
        assert!(events.iter().any(|event| {
            event["fields"]["event_name"] == "websocket.scan.close.timeout"
                && event["fields"]["scan_id"] == "requested-scan"
                && event["fields"]["outcome"] == "closed"
        }));
        let _ = shutdown.send(());
    }

    /// Drives the production sink/stream types (`SplitSink<WebSocket, _>`,
    /// `SplitStream<WebSocket>`) through the closed-channel and failed-initial-
    /// send exits, which the full-handler tests cannot reach because the
    /// handler keeps the broadcast sender alive.
    #[tokio::test]
    async fn production_websocket_halves_stop_on_closed_channels_and_failed_initial_send() {
        let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let app = Router::new().route(
            "/{mode}",
            get(move |ws: WebSocketUpgrade, Path(mode): Path<String>| {
                let done_tx = done_tx.clone();
                async move {
                    ws.on_upgrade(move |socket| async move {
                        let (mut sender, receiver) = socket.split();
                        let (tx, rx) = broadcast::channel::<ProgressMessage>(1);
                        match mode.as_str() {
                            "global" => {
                                drop(tx);
                                send_global_progress(sender, rx, 30).await;
                            }
                            "scan" => {
                                drop(tx);
                                assert!(
                                    !send_scan_progress(sender, rx, "scan-closed".into(), 30).await
                                );
                            }
                            _ => {
                                let _ = sender.close().await;
                                scan_websocket_connection(
                                    sender,
                                    receiver,
                                    "scan-initial-failure".to_string(),
                                    rx,
                                    30,
                                )
                                .await;
                                drop(tx);
                            }
                        }
                        let _ = done_tx.send(mode);
                    })
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("address should resolve");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        for mode in ["global", "scan", "initial-failure"] {
            let (_socket, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/{mode}"))
                .await
                .expect("websocket should connect");
            let finished = tokio::time::timeout(Duration::from_secs(5), done_rx.recv())
                .await
                .expect("server half should finish")
                .expect("completion should be reported");
            assert_eq!(finished, mode);
        }
        server.abort();
    }
}
