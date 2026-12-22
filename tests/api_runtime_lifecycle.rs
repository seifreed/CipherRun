#![cfg(all(unix, feature = "api"))]

use std::{
    fs::File,
    net::TcpListener,
    process::{Child, Command, Stdio},
    time::Duration,
};

struct RunningServer(Child);

impl Drop for RunningServer {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

#[tokio::test]
async fn api_server_http_health_and_shutdown_emit_lifecycle_events() {
    let directory = tempfile::tempdir().expect("temporary directory should be created");
    let config_path = directory.path().join("api.toml");
    let token_path = cipherrun::api::ApiConfig::create_example(&config_path)
        .expect("API config fixture should be created");
    let token = std::fs::read_to_string(token_path).expect("bootstrap token should be readable");
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback port should be available");
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let log_path = directory.path().join("server.jsonl");
    let server = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
        .args([
            "--serve",
            "--api-config",
            config_path.to_str().unwrap(),
            "--api-host",
            "127.0.0.1",
            "--api-port",
            &port.to_string(),
        ])
        .env("CIPHERRUN_LOG_FORMAT", "json")
        .env("RUST_LOG", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::from(File::create(&log_path).unwrap()))
        .spawn()
        .expect("API server process should start");
    let mut server = RunningServer(server);

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            assert!(
                server.0.try_wait().unwrap().is_none(),
                "API server exited before becoming healthy"
            );
            if reqwest::get(format!("http://127.0.0.1:{port}/health"))
                .await
                .is_ok_and(|response| response.status().is_success())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("API server should become healthy on loopback");

    assert!(
        Command::new("/bin/kill")
            .args(["-TERM", &server.0.id().to_string()])
            .status()
            .expect("SIGTERM should be delivered")
            .success()
    );
    let status = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(status) = server
                .0
                .try_wait()
                .expect("API server status should be readable")
            {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("API server should stop after SIGTERM");
    assert!(
        status.success(),
        "API server should shut down cleanly: {status}"
    );

    let logs = std::fs::read_to_string(log_path).expect("server diagnostics should be readable");
    let events = logs
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .collect::<Vec<_>>();
    for (event_name, field, value) in [
        ("api_server.listening", "transport", "http"),
        ("api_server.shutdown_requested", "signal", "SIGTERM"),
    ] {
        assert!(
            events.iter().any(|event| {
                event["fields"]["event_name"] == event_name && event["fields"][field] == value
            }),
            "missing lifecycle event {event_name}: {logs}"
        );
    }
    assert!(
        events
            .iter()
            .any(|event| event["fields"]["event_name"] == "api_server.stopped"),
        "server shutdown should be logged: {logs}"
    );
    assert!(
        !logs.contains(&token),
        "logs must not expose the bootstrap token"
    );
}
