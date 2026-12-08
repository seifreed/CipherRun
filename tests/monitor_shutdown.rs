#![cfg(unix)]

use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

#[tokio::test]
async fn monitor_command_logs_start_and_shuts_down_cleanly_on_sigterm() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_cipherrun"))
        .arg("--monitor")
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
            "-TERM",
            &child
                .id()
                .expect("monitor should have a process id")
                .to_string(),
        ])
        .status()
        .await
        .expect("SIGTERM should be sent to the monitor process");
    assert!(signal.success(), "kill should deliver SIGTERM");

    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("monitor should shut down after SIGTERM")
        .expect("monitor process should exit");
    assert!(
        status.success(),
        "monitor should report successful shutdown"
    );
}
