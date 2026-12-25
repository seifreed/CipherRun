#![cfg(unix)]

use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::Command;

async fn assert_monitor_shuts_down_after_signal(signal_name: &str) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
        // A closed local port: the daemon needs a domain to start.
        .args([
            "--monitor",
            "--monitor-domain",
            "localhost:1",
            "--allow-private",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("monitor process should start");

    let ready = tokio::time::timeout(Duration::from_secs(15), async {
        let stderr = child.stderr.as_mut().expect("stderr should be captured");
        let mut lines = BufReader::new(stderr).lines();
        while let Some(line) = lines.next_line().await? {
            if line.contains("monitor.started") {
                return Ok::<(), std::io::Error>(());
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "monitor exited before logging its started event",
        ))
    })
    .await;

    if !matches!(ready, Ok(Ok(()))) {
        let _ = child.kill().await;
        panic!("monitor did not start cleanly: {ready:?}");
    }

    let signal = Command::new("/bin/kill")
        .args([
            &format!("-{signal_name}"),
            &child
                .id()
                .expect("monitor should have a process id")
                .to_string(),
        ])
        .status()
        .await
        .unwrap_or_else(|error| panic!("SIG{signal_name} should be sent: {error}"));
    assert!(signal.success(), "kill should deliver SIG{signal_name}");

    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap_or_else(|_| panic!("monitor should shut down after SIG{signal_name}"))
        .expect("monitor process should exit");
    assert!(
        status.success(),
        "monitor should report successful shutdown"
    );
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .expect("monitor stderr should remain captured")
        .read_to_string(&mut stderr)
        .await
        .expect("monitor logs should be readable");
    assert!(
        stderr.contains(&format!("signal=\"SIG{signal_name}\"")),
        "monitor should log the received signal, got: {stderr}"
    );
}

#[tokio::test]
async fn monitor_command_logs_start_and_shuts_down_cleanly_on_sigterm() {
    assert_monitor_shuts_down_after_signal("TERM").await;
}

#[tokio::test]
async fn monitor_command_shuts_down_cleanly_on_sigint() {
    assert_monitor_shuts_down_after_signal("INT").await;
}
