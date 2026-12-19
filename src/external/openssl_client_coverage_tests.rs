use super::parse_connection_info;
#[cfg(unix)]
use super::{OpenSslClient, OpenSslClientOptions, collect_child_output_with_timeout};
#[cfg(unix)]
use std::time::Duration;

#[test]
fn parse_connection_info_accepts_a_negotiated_cipher_inside_the_session() {
    let info = parse_connection_info(
        "SSL-Session:\n    Protocol  : TLSv1.3\n    Cipher    : TLS_AES_128_GCM_SHA256\n    Cipher    : (NONE)\n",
    );

    assert_eq!(info.protocol, "TLSv1.3");
    assert_eq!(info.cipher, "TLS_AES_128_GCM_SHA256");
}

#[cfg(unix)]
#[test]
fn configured_timeout_runs_the_child_wait_path() {
    let client = OpenSslClient::with_path("/bin/sh");
    let options = OpenSslClientOptions {
        host: "example.com".to_string(),
        timeout: Some(Duration::from_secs(1)),
        ..OpenSslClientOptions::default()
    };

    let result = client
        .run(&options)
        .expect("a child process that exits with an error should produce a result");

    assert!(!result.success);
    assert_ne!(result.exit_code, 0);
}

#[test]
#[cfg(unix)]
fn child_wait_errors_are_propagated_after_output_readers_start() {
    let mut command = std::process::Command::new("/bin/sh");
    command
        .arg("-c")
        .arg("exit 0")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let child = command.spawn().expect("test child should start");

    let error = collect_child_output_with_timeout(child, Duration::from_secs(1), |_, _| {
        Err(crate::TlsError::Other(
            "injected child wait failure".to_string(),
        ))
    })
    .expect_err("child wait errors should propagate to the caller");

    assert!(error.to_string().contains("injected child wait failure"));
}
